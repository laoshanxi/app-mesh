#pragma once

#include <future>
#include <memory>
#include <string>

#include "../../common/TimerHandler.h"

#define HMAC_HTTP_HEADER "X-Request-HMAC"
#define ENV_PSK_SHM "PSK_SHM_NAME"

class SharedMemory;

/// One instance per managed system process spawn; the constructor generates a fresh pre-shared key.
class HMACVerifier : public TimerHandler
{
public:
	HMACVerifier();
	~HMACVerifier();

	std::string generateHMAC(const std::string &message) const;
	bool verifyHMAC(const std::string &message, const std::string &receivedHmac) const;

	/// Absolute path of the key segment for ENV_PSK_SHM (empty on failure); execUser hands the segment to that user.
	std::string writePSKToSHM(const std::string &execUser = "");
	bool waitPSKRead();      ///< Blocking; after waitPSKReadAsync reports the async result instead
	void waitPSKReadAsync(); ///< Polls on the timer thread for restart paths that must not block

private:
	HMACVerifier(const HMACVerifier &) = delete;
	HMACVerifier &operator=(const HMACVerifier &) = delete;
	HMACVerifier(HMACVerifier &&) = delete;
	HMACVerifier &operator=(HMACVerifier &&) = delete;

	const std::string m_psk;
	std::shared_ptr<SharedMemory> m_shmPtr;
	std::shared_future<bool> m_readResult;
};
