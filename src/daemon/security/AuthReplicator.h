#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>

class AuthReplicator
{
public:
	static AuthReplicator &instance();

	/// Reads the replication env config; on the owner side (token file only)
	/// publishes the shared token. No-op without APPMESH_AUTH_REPLICATION_TOKEN_FILE.
	void start();

	void notifyPolicyMiss();
	void synchronizeBeforeRecovery();

	AuthReplicator(const AuthReplicator &) = delete;
	AuthReplicator &operator=(const AuthReplicator &) = delete;

private:
	AuthReplicator() = default;
	~AuthReplicator();
	void run();
	void pullOnce();
	void ensureOwnerTokenFile();

	std::string m_source;    // scheme://host[:port] of the owner engine listener
	std::string m_tokenFile;
	std::string m_caPath;
	int m_intervalSeconds = 30;
	// Vault-sourced token cache, touched only by the worker thread: every KV
	// read lands in the Vault audit log, so the token is re-read on a TTL (and
	// on a rejected pull) instead of once per interval.
	std::string m_vaultToken;
	std::chrono::steady_clock::time_point m_vaultTokenAt;
	bool m_vaultTokenStale = false;
	std::mutex m_mutex;
	std::condition_variable m_wakeup;
	std::thread m_worker;
	bool m_missPending = false;
	bool m_stopped = false;
};
