#include "AuthReplicationTokens.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <utility>

#include "../../common/Utility.h"

namespace
{
	// Audit label for a bare token line. The owner-published shared file and the
	// per-follower single-token files carry no label column, so a line without a
	// label is a token, not a reject. The label must stay non-empty: matchToken
	// returns the label and an empty return is the "no match" sentinel the
	// replication endpoint keys its 401 on.
	constexpr const char *UNLABELED_TOKEN_LABEL = "shared";
}

namespace AuthReplication
{
	std::vector<AcceptedToken> parseTokenFile(const std::string &fileContent)
	{
		std::vector<AcceptedToken> tokens;
		std::istringstream stream(fileContent);
		std::string line;
		while (std::getline(stream, line))
		{
			const auto trimmed = Utility::stdStringTrim(line);
			if (trimmed.empty() || trimmed.front() == '#')
				continue;
			const auto separator = trimmed.find_first_of(" \t");
			if (separator == std::string::npos)
			{
				tokens.push_back({trimmed, UNLABELED_TOKEN_LABEL});
				continue;
			}
			auto label = Utility::stdStringTrim(trimmed.substr(separator));
			tokens.push_back({trimmed.substr(0, separator), label.empty() ? UNLABELED_TOKEN_LABEL : label});
		}
		return tokens;
	}

	std::string matchToken(const std::vector<AcceptedToken> &tokens, const std::string &presented)
	{
		std::string matched;
		for (const auto &accepted : tokens)
		{
			// Length must match exactly: folding the size delta into the
			// unsigned-char diff would let sizes differing by a multiple of
			// 256 fall through to a prefix comparison.
			if (presented.size() != accepted.token.size())
				continue;
			volatile unsigned char diff = 0;
			for (size_t i = 0; i < presented.size(); ++i)
				diff |= static_cast<unsigned char>(presented[i]) ^ static_cast<unsigned char>(accepted.token[i]);
			if (diff == 0)
				matched = accepted.label;
		}
		return matched;
	}

	std::string matchToken(const std::string &fileContent, const std::string &presented)
	{
		return matchToken(parseTokenFile(fileContent), presented);
	}

	bool isValidLabel(const std::string &label)
	{
		return !label.empty() &&
			   std::all_of(label.begin(), label.end(), [](unsigned char c) {
				   return std::isalnum(c) || c == '.' || c == '_' || c == '-';
			   });
	}

	ReplicationLabelCache::Entry ReplicationLabelCache::lookup(const std::string &label,
															  std::chrono::steady_clock::time_point now) const
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		const auto it = m_labels.find(label);
		if (it == m_labels.end())
			return {};
		const auto age = now - it->second.refreshedAt;
		return {it->second.token, age < LABEL_VERIFY_BACKSTOP, age >= LABEL_READ_SPACING};
	}

	void ReplicationLabelCache::store(const std::string &label, const std::string &token,
									  std::chrono::steady_clock::time_point now)
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		if (m_labels.size() >= LABEL_LIMIT && m_labels.find(label) == m_labels.end())
			m_labels.clear();
		m_labels[label] = {token, now};
	}

	void ReplicationLabelCache::clear()
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		m_labels.clear();
	}

	size_t ReplicationLabelCache::size() const
	{
		std::lock_guard<std::mutex> lock(m_mutex);
		return m_labels.size();
	}
} // namespace AuthReplication
