#include "ReplicationSnapshot.h"

#include "../../common/Utility.h"
#include "../../common/json.h"
#include "AuthorizationStore.h"
#include "../Configuration.h"
#include "TenancyStore.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>

namespace
{
	const char *TRANSACTION_FILE = "replica-policy-transaction.yaml";

	std::string transactionPath()
	{
		return Utility::getWorkConfigFilePath(TRANSACTION_FILE);
	}

	void writeTransaction(const Json::Value &snapshot)
	{
		Json::Value journal(Json::objectValue);
		journal["snapshot"] = snapshot;
		const auto path = transactionPath();
		Utility::createDirectory(std::filesystem::path(path).parent_path().string());
		Utility::writeFileAtomic(path, Utility::jsonToYaml(journal), 0600, "replication transaction journal");
	}

	bool hasCapability(const Json::Value &root, const char *capability)
	{
		if (!root.isMember("capabilities") || !root["capabilities"].isArray())
			return false;
		const auto &capabilities = root["capabilities"];
		return std::any_of(capabilities.begin(), capabilities.end(), [capability](const Json::Value &entry)
						   { return entry.isString() && entry.asString() == capability; });
	}
}

std::recursive_mutex &ReplicationSnapshot::mutex()
{
	static std::recursive_mutex value;
	return value;
}

std::string ReplicationSnapshot::contentHash(const Json::Value &root)
{
	Json::Value content(Json::objectValue);
	content["Authorization"] = root["Authorization"];
	content["Tenancy"] = root["Tenancy"];
	return Utility::sha256Hex(JSON::dump(content));
}

Json::Value ReplicationSnapshot::capture(const AuthorizationStore &authorization, const TenancyStore &tenancy)
{
	std::lock_guard<std::recursive_mutex> guard(mutex());
	auto root = authorization.replicationSnapshotJson();
	root["Tenancy"] = tenancy.replicationSnapshotJson();
	root["snapshot_version"] = Json::Int64(VERSION);
	root["capabilities"] = Json::Value(Json::arrayValue);
	root["capabilities"].append(ATOMIC_CAPABILITY);
	root["owner_revision"] = root["Tenancy"]["revision"];
	root["content_hash"] = contentHash(root);
	return root;
}

Json::Value ReplicationSnapshot::recoveredSection(const char *section)
{
	const auto path = transactionPath();
	if (!Utility::isFileExist(path))
		return Json::Value(Json::nullValue);
	const auto journal = Utility::yamlToJson(YAML::LoadFile(path));
	if (!journal.isObject() || !journal.isMember("snapshot") || !journal["snapshot"].isObject())
		throw std::invalid_argument("replication transaction journal is invalid");
	if (!journal["snapshot"].isMember(section))
		throw std::invalid_argument("replication transaction journal is incomplete");
	return journal["snapshot"][section];
}

bool ReplicationSnapshot::apply(AuthorizationStore &authorization, TenancyStore &tenancy, const Json::Value &root)
{
	std::unique_lock<std::recursive_mutex> guard(mutex());
	if (!root.isObject())
		throw std::invalid_argument("replication snapshot must be an object");
	const auto version = root.get("snapshot_version", 1).asInt64();
	if (version < 1 || version > VERSION)
		throw std::invalid_argument("unsupported replication snapshot version");
	Json::Value incoming = root;
	if (!incoming.isMember("Tenancy"))
	{
		if (version != 1)
			throw std::invalid_argument("replication snapshot is missing Tenancy");
		// A legacy owner has no tenancy state to replicate. Retract cached custom
		// policy instead of leaving stale allow bindings active indefinitely.
		incoming["Tenancy"]["apiVersion"] = "appmesh.io/v1";
		incoming["Tenancy"]["revision"] = Json::UInt64(tenancy.revision() + 1);
	}
	if (version == VERSION)
	{
		if (!hasCapability(incoming, ATOMIC_CAPABILITY))
			throw std::invalid_argument("owner lacks the atomic authorization+tenancy replication capability");
		if (!incoming.isMember("owner_revision") || incoming["owner_revision"] != incoming["Tenancy"]["revision"])
			throw std::invalid_argument("replication owner_revision does not match the tenancy revision");
		if (!incoming.isMember("content_hash") || !incoming["content_hash"].isString() ||
			incoming["content_hash"].asString() != contentHash(incoming))
			throw std::invalid_argument("replication snapshot content hash does not match");
	}

	// Both parses complete before the journal or either live store is touched.
	authorization.validateReplicatedPolicy(incoming);
	tenancy.validateReplicatedSnapshot(incoming["Tenancy"]);
	const auto previousAuthorization = authorization.replicationSnapshotJson();
	const auto previousTenancy = tenancy.replicationSnapshotJson();
	writeTransaction(incoming);
	bool tenancyChanged = false;
	bool authorizationChanged = false;
	try
	{
		tenancyChanged = tenancy.applyReplicatedSnapshot(incoming["Tenancy"]);
		authorizationChanged = authorization.applyReplicatedPolicy(incoming);
	}
	catch (...)
	{
		bool rollbackFailed = false;
		if (authorizationChanged)
		{
			try
			{
				authorization.applyReplicatedPolicy(previousAuthorization);
			}
			catch (const std::exception &e)
			{
				rollbackFailed = true;
				LOG_ERR << "ReplicationSnapshot::apply() authorization rollback failed: " << e.what();
			}
		}
		if (tenancyChanged)
		{
			try
			{
				tenancy.restoreReplicatedSnapshot(previousTenancy);
			}
			catch (const std::exception &e)
			{
				rollbackFailed = true;
				LOG_ERR << "ReplicationSnapshot::apply() tenancy rollback failed: " << e.what();
			}
		}
		if (!rollbackFailed)
			Utility::removeFile(transactionPath());
		throw;
	}
	Utility::removeFile(transactionPath());
	// Runs unlocked: removeApp takes the app-mutation lock (inverted order) and may block on I/O.
	guard.unlock();
	Configuration::instance()->reconcileTenancyNamespaces();
	return tenancyChanged || authorizationChanged;
}
