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

	/// Read the replication env config and start the worker; no-op without APPMESH_AUTH_REPLICATION_TOKEN_FILE.
	void start();

	void notifyPolicyMiss();
	void synchronizeBeforeRecovery();

private:
	AuthReplicator() = default;
	~AuthReplicator();
	AuthReplicator(const AuthReplicator &) = delete;
	AuthReplicator &operator=(const AuthReplicator &) = delete;

	void run();
	void pullOnce();
	void ensureOwnerTokenFile();

	std::string m_source; ///< scheme://host[:port] of the owner engine listener
	std::string m_tokenFile;
	std::string m_caPath;
	int m_intervalSeconds = 30;
	/// Vault-sourced token cache for the worker thread; re-read on TTL or rejected pull to limit audit reads.
	std::string m_vaultToken;
	std::chrono::steady_clock::time_point m_vaultTokenAt;
	bool m_vaultTokenStale = false;
	std::mutex m_mutex;
	std::condition_variable m_wakeup;
	std::thread m_worker;
	bool m_missPending = false;
	bool m_stopped = false;
};
