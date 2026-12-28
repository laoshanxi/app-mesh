#include "RequestHardening.h"

#include "../../common/Utility.h"
#include <algorithm>
#include <chrono>

#include "../Configuration.h"
#include "InternalCapability.h"
#include "RequestSignature.h"
#include "Security.h"
#include "SecurityCrypto.h"

namespace
{
	bool isInternalCapabilityBearer(const std::string &bearer)
	{
		const auto capability = Utility::bearerCredential(bearer);
		return capability.size() > std::char_traits<char>::length(InternalCapability::PREFIX) &&
			   Utility::startWith(capability, InternalCapability::PREFIX);
	}

	bool isReplicationPull(const std::string &path, const std::string &bearer)
	{
		return path == "/appmesh/auth/replication/policy" && !bearer.empty();
	}
}

RequestHardening &RequestHardening::instance()
{
	static RequestHardening singleton;
	return singleton;
}

namespace
{
	bool isFileRoute(const std::string &path)
	{
		return path == "/appmesh/files";
	}
}

std::string RequestHardening::canonicalFileRoute(const std::string &path, const std::uint8_t *&body,
												 std::size_t &bodySize)
{
	auto signingPath = path;
	if (signingPath == "/appmesh/files/ws")
		signingPath.resize(signingPath.size() - 3);
	if (isFileRoute(signingPath))
	{
		body = nullptr;
		bodySize = 0;
	}
	return signingPath;
}

RequestHardening::Decision RequestHardening::evaluate(const Input &input)
{
	Decision decision;
	const auto config = Configuration::instance();
	if (!config)
		return decision;
	const auto replayMode = config->getRequestReplayProtection();
	const auto signatureMode = config->getRequestSignature();
	if (replayMode == "off" && signatureMode == "off")
		return decision;

	const auto window = std::clamp(config->getRequestReplayWindowSeconds(), 10, 3600);
	const bool hasSignatureHeaders =
		!input.keyId.empty() || !input.timestamp.empty() || !input.signature.empty();
	const bool authenticated = !input.bearer.empty() || !input.transportPrincipal.empty();
	if (isInternalCapabilityBearer(input.bearer))
		return decision;
	if (isReplicationPull(input.path, input.bearer))
		return decision;
	if (!authenticated && !hasSignatureHeaders)
		return decision;

	bool signatureValid = false;
	if (signatureMode != "off")
	{
		if (hasSignatureHeaders)
		{
			const auto verification =
				RequestSignature::verify(input.method, input.path, RequestSignature::canonicalQuery(input.query),
										 input.body, input.bodySize, input.keyId, input.timestamp, input.nonce,
										 input.signature, std::chrono::seconds(window));
			if (!verification.valid)
			{
				if (signatureMode == "enforce")
				{
					decision.action = Decision::Action::Reject;
					decision.status = 401;
					decision.reason = verification.reason;
					return decision;
				}
				decision.audit = true;
				decision.reason = "invalid request signature: " + verification.reason;
			}
			else
				signatureValid = true;
		}
		else if (authenticated)
		{
			const bool agentPrecheck = input.agentPrecheck && input.method == "GET" &&
									   input.path == "/appmesh/principals/self";
			if (!agentPrecheck)
			{
				if (signatureMode == "enforce")
				{
					decision.action = Decision::Action::Reject;
					decision.status = 401;
					decision.reason = "request signature required";
					return decision;
				}
				decision.audit = true;
				decision.reason = "request signature required";
			}
		}
	}

	if (!authenticated && !signatureValid)
		return decision;

	if (replayMode != "off")
	{
		auto nonce = input.nonce;
		if (nonce.empty() && input.persistentTransport)
			nonce = input.fallbackNonce;
		if (!nonce.empty() && !RequestSignature::isNonceShape(nonce))
			nonce.clear();
		if (nonce.empty())
		{
			if (replayMode == "enforce" && authenticated)
			{
				decision.action = Decision::Action::Reject;
				decision.status = 401;
				decision.reason = "request nonce required";
				return decision;
			}
		}
		else
		{
			const auto acceptance = window + 30;
			if (SecurityCrypto::isDigits(input.timestamp))
			{
				const auto claimed = std::stoll(input.timestamp);
				const auto now = SecurityCrypto::nowSeconds();
				if (claimed < now - acceptance || claimed > now + acceptance)
				{
					if (replayMode == "enforce")
					{
						decision.action = Decision::Action::Reject;
						decision.status = 401;
						decision.reason = "request timestamp is outside the replay window";
						return decision;
					}
					decision.audit = true;
					if (decision.reason.empty())
						decision.reason = "stale request timestamp";
				}
			}
			std::string namespaceKey;
			if (!input.transportPrincipal.empty())
				namespaceKey = input.transportPrincipal;
			else if (const auto credential = Utility::bearerCredential(input.bearer); !credential.empty())
				namespaceKey = "bearer:" + RequestSignature::sha256Hex(credential.data(), credential.size()).substr(0, 16);
			if (namespaceKey.empty())
				namespaceKey = input.keyId.empty()
								   ? "anonymous"
								   : "key:" + RequestSignature::sha256Hex(input.keyId.data(), input.keyId.size()).substr(0, 16);
			if (m_guard.check(namespaceKey, nonce, std::chrono::seconds(acceptance)) == ReplayGuard::Verdict::Duplicate)
			{
				if (replayMode == "enforce")
				{
					decision.action = Decision::Action::Reject;
					decision.status = 409;
					decision.reason = "replayed request nonce";
					return decision;
				}
				decision.audit = true;
				if (decision.reason.empty())
					decision.reason = "replayed request nonce";
			}
		}
	}
	return decision;
}
