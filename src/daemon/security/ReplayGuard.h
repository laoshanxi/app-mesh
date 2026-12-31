#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

/// Node-local nonce dedup cache for replay protection: nonces are remembered per identity
/// namespace for at least the window; deliberately not replicated between nodes.
class ReplayGuard
{
public:
	enum class Verdict
	{
		First,
		Duplicate,
	};

	/// Hard cap so unique-nonce floods cannot grow the cache; expired entries are swept first.
	static constexpr std::size_t MAX_ENTRIES = 100000;

	ReplayGuard() = default;

	/// Record `nonce` under `namespaceKey`; returns Duplicate when the pair is still recorded.
	Verdict check(const std::string &namespaceKey, const std::string &nonce, std::chrono::seconds window);

	std::size_t size() const;
	void clear();

private:
	ReplayGuard(const ReplayGuard &) = delete;
	ReplayGuard &operator=(const ReplayGuard &) = delete;

	struct Entry
	{
		std::chrono::steady_clock::time_point recordedAt;
		std::uint64_t sequence;
	};

	void sweepLocked(std::chrono::steady_clock::time_point now, std::chrono::seconds window);

	mutable std::mutex m_mutex;
	std::unordered_map<std::string, Entry> m_seen;
	std::uint64_t m_insertCounter = 0;
};
