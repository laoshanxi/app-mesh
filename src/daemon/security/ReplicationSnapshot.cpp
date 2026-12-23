#include "ReplicationSnapshot.h"

#include "../../common/Utility.h"
#include "../../common/json.h"
#include "AuthorizationStore.h"
#include "../Configuration.h"
#include "TenancyStore.h"

#include <algorithm>
#include <stdexcept>

const char *const ReplicationSnapshot::ATOMIC_CAPABILITY = "authorization+tenancy-atomic-v2";
const std::int64_t ReplicationSnapshot::VERSION;

namespace
{
	const char *TRANSACTION_FILE = "replica-policy-transaction.yaml";

	std::string transactionPath()
	{
		return Utility::getWorkConfigFilePath(TRANSACTION_FILE);
	}

	void writeTransaction(const nlohmann::json &snapshot)
	{
		nlohmann::json journal;
		journal["snapshot"] = snapshot;
		const auto path = transactionPath();
		Utility::createDirectory(fs::path(path).parent_path().string());
		Utility::writeFileAtomic(path, Utility::jsonToYaml(journal), 0600, "replication transaction journal");
	}

	bool hasCapability(const nlohmann::json &root, const char *capability)
	{
		if (!root.contains("capabilities") || !root.at("capabilities").is_array())
			return false;
		const auto &capabilities = root.at("capabilities");
		return std::any_of(capabilities.begin(), capabilities.end(),
						   [capability](const nlohmann::json &entry)
						   { return entry.is_string() && entry.get<std::string>() == capability; });
	}
}

std::recursive_mutex &ReplicationSnapshot::mutex()
{
	static std::recursive_mutex value;
	return value;
}

std::string ReplicationSnapshot::contentHash(const nlohmann::json &root)
{
	nlohmann::json content;
	content["Authorization"] = root.value("Authorization", nlohmann::json());
	content["Tenancy"] = root.value("Tenancy", nlohmann::json());
	return Utility::sha256Hex(JSON::dump(content));
}

nlohmann::json ReplicationSnapshot::capture(const AuthorizationStore &authorization, const TenancyStore &tenancy)
{
	std::lock_guard<std::recursive_mutex> guard(mutex());
	auto root = authorization.replicationSnapshotJson();
	root["Tenancy"] = tenancy.replicationSnapshotJson();
	root["snapshot_version"] = VERSION;
	root["capabilities"] = nlohmann::json::array();
	root["capabilities"].push_back(ATOMIC_CAPABILITY);
	root["owner_revision"] = root["Tenancy"]["revision"];
	root["content_hash"] = contentHash(root);
	return root;
}

nlohmann::json ReplicationSnapshot::recoveredSection(const char *section)
{
	const auto path = transactionPath();
	if (!Utility::isFileExist(path))
		return nlohmann::json();
	const auto journal = Utility::yamlToJson(YAML::LoadFile(path));
	if (!journal.is_object() || !journal.contains("snapshot") || !journal.at("snapshot").is_object())
		throw std::invalid_argument("replication transaction journal is invalid");
	if (!journal.at("snapshot").contains(section))
		throw std::invalid_argument("replication transaction journal is incomplete");
	return journal.at("snapshot").at(section);
}

bool ReplicationSnapshot::apply(AuthorizationStore &authorization, TenancyStore &tenancy, const nlohmann::json &root)
{
	std::lock_guard<std::recursive_mutex> guard(mutex());
	if (!root.is_object())
		throw std::invalid_argument("replication snapshot must be an object");
	const auto version = root.value("snapshot_version", static_cast<std::int64_t>(1));
	if (version < 1 || version > VERSION)
		throw std::invalid_argument("unsupported replication snapshot version");
	nlohmann::json incoming = root;
	if (!incoming.contains("Tenancy") || incoming.at("Tenancy").is_null())
	{
		if (version != 1)
			throw std::invalid_argument("replication snapshot is missing Tenancy");
		// A legacy owner has no tenancy state to replicate. Retract cached custom
		// policy instead of leaving stale allow bindings active indefinitely.
		incoming["Tenancy"]["apiVersion"] = "appmesh.io/v1";
		incoming["Tenancy"]["revision"] = tenancy.revision() + 1;
	}
	if (version == VERSION)
	{
		if (!hasCapability(incoming, ATOMIC_CAPABILITY))
			throw std::invalid_argument("owner lacks the atomic authorization+tenancy replication capability");
		if (!incoming.contains("owner_revision") || incoming.at("owner_revision") != incoming.at("Tenancy").at("revision"))
			throw std::invalid_argument("replication owner_revision does not match the tenancy revision");
		if (!incoming.contains("content_hash") || !incoming.at("content_hash").is_string() ||
			incoming.at("content_hash").get<std::string>() != contentHash(incoming))
			throw std::invalid_argument("replication snapshot content hash does not match");
	}

	// Both parses complete before the journal or either live store is touched.
	authorization.validateReplicatedPolicy(incoming);
	tenancy.validateReplicatedSnapshot(incoming.at("Tenancy"));
	const auto previousAuthorization = authorization.replicationSnapshotJson();
	const auto previousTenancy = tenancy.replicationSnapshotJson();
	writeTransaction(incoming);
	bool tenancyChanged = false;
	bool authorizationChanged = false;
	try
	{
		tenancyChanged = tenancy.applyReplicatedSnapshot(incoming.at("Tenancy"));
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
	Configuration::instance()->reconcileTenancyNamespaces();
	return tenancyChanged || authorizationChanged;
}
