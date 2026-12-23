// src/common/Utility.cpp
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <errno.h>
#include <fstream>
#include <list>
#include <locale>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#include <iterator>
#include <iconv.h>
#include <sys/file.h>
#include <thread>
#if !defined(_WIN32)
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <ace/OS.h>
#include <ace/UUID.h>
#include <openssl/crypto.h>
#include <boost/algorithm/string.hpp>
#include <boost/archive/iterators/base64_from_binary.hpp>
#include <boost/archive/iterators/binary_from_base64.hpp>
#include <boost/archive/iterators/transform_width.hpp>
#include <boost/filesystem.hpp>
#include <boost/program_options/parsers.hpp>
#include <hashidsxx/hashids.cpp>
#include <hashidsxx/hashids.h>
#include <nlohmann/json.hpp>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>

#ifdef __has_include
#if __has_include(<ace/SSL/SSL_Context.h>)
#include <ace/SSL/SSL_Context.h>
#else
#include <ace/SSL_Context.h>
#endif
#else
#include <ace/SSL/SSL_Context.h>
#endif

#include "DateTime.h"
#include "Utility.h"
#include "os/chown.h"
#include "os/filesystem.h"
#include "os/linux.h"

#include <openssl/evp.h>

bool Utility::isNumber(const std::string &str)
{
	std::string s = str;
	if (s.empty())
		return false;

	size_t start = (s[0] == '-' || s[0] == '+') ? 1 : 0;
	if (start == 1 && s.size() == 1)
		return false;

	return std::all_of(s.begin() + start, s.end(), ::isdigit);
}

// The credential after a case-insensitive "Bearer" scheme; empty when absent.
std::string Utility::bearerCredential(const std::string &authorization)
{
	const auto value = stdStringTrim(authorization);
	const auto separator = value.find(' ');
	if (separator == std::string::npos)
		return {};
	auto scheme = value.substr(0, separator);
	std::transform(scheme.begin(), scheme.end(), scheme.begin(),
				   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
	if (scheme != "bearer")
		return {};
	return stdStringTrim(value.substr(separator + 1));
}

std::string Utility::stdStringTrim(const std::string &str)
{
	auto front = std::find_if_not(str.begin(), str.end(), [](int c)
								  { return std::isspace(c); });
	auto back = std::find_if_not(str.rbegin(), str.rend(), [](int c)
								 { return std::isspace(c); })
					.base();
	return (back <= front ? std::string() : std::string(front, back));
}

std::string Utility::stdStringTrim(const std::string &str, char trimChar, bool leftTrim, bool rightTrim)
{
	char *line = const_cast<char *>(str.c_str());
	// trim the line on the left and on the right
	std::size_t len = str.length();
	std::size_t start = 0;
	while (leftTrim && trimChar == (*line))
	{
		++line;
		--len;
		++start;
	}
	while (rightTrim && len > 0 && trimChar == (line[len - 1]))
	{
		--len;
	}
	return len >= start ? str.substr(start, len) : str.substr(start);
}

std::string Utility::stdStringTrim(const std::string &str, const std::string &trimChars, bool leftTrim, bool rightTrim)
{
	std::string result = str;
	while (trimChars.length() && leftTrim && result.length() >= trimChars.length() && 0 == strncmp(result.c_str(), trimChars.c_str(), trimChars.length()))
	{
		result = result.c_str() + trimChars.length();
	}

	while (trimChars.length() && rightTrim && result.length() >= trimChars.length() && 0 == strncmp(result.c_str() + (result.length() - trimChars.length()), trimChars.c_str(), trimChars.length()))
	{
		result[result.length() - trimChars.length()] = '\0';
		result = result.c_str();
	}

	return result;
}

const std::string Utility::getExecutablePath()
{
	const static char fname[] = "Utility::getExecutablePath() ";
	char buf[PATH_MAX] = {0};
	auto count = ACE_OS::readlink("/proc/self/exe", buf, PATH_MAX);
	if (count < 0 || count >= PATH_MAX)
	{
		LOG_ERR << fname << "Failed to read /proc/self/exe: " << last_error_msg();
		return "";
	}
	buf[count] = '\0';
	return buf;
}
const std::string &Utility::getBinDir()
{
	static const std::string selfBinDir = fs::path(getExecutablePath()).parent_path().string();
	return selfBinDir;
}

const std::string &Utility::getHomeDir()
{
	static const std::string homeDir = fs::path(getBinDir()).parent_path().string();
	return homeDir;
}

namespace
{
	struct WorkDirState
	{
		std::mutex mutex;
		std::string overrideDir;
		const std::string defaultDir = (fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR).string();
	};
	WorkDirState &workDirState()
	{
		static WorkDirState state;
		return state;
	}
}

const std::string &Utility::getWorkDir()
{
	auto &state = workDirState();
	std::lock_guard<std::mutex> guard(state.mutex);
	return state.overrideDir.empty() ? state.defaultDir : state.overrideDir;
}

void Utility::setWorkDir(const std::string &workDir)
{
	auto &state = workDirState();
	std::lock_guard<std::mutex> guard(state.mutex);
	state.overrideDir = workDir;
}

std::string Utility::expandPathTokens(const std::string &input)
{
	static const std::string homeToken = "${APPMESH_HOME}";
	static const std::string workToken = "${APPMESH_WORK_DIR}";
	if (input.find("${") == std::string::npos)
		return input;

	std::string result;
	result.reserve(input.size());
	size_t pos = 0;
	while (pos < input.size())
	{
		const size_t next = input.find("${", pos);
		if (next == std::string::npos)
		{
			result.append(input, pos, std::string::npos);
			break;
		}
		result.append(input, pos, next - pos);
		if (input.compare(next, homeToken.size(), homeToken) == 0)
		{
			result.append(getHomeDir());
			pos = next + homeToken.size();
		}
		else if (input.compare(next, workToken.size(), workToken) == 0)
		{
			result.append(getWorkDir());
			pos = next + workToken.size();
		}
		else
		{
			result.append("${", 2);
			pos = next + 2;
		}
	}
	return result;
}

const std::string Utility::getWorkConfigFilePath(const std::string &configFile)
{
	return (fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR / APPMESH_WORK_CONFIG_DIR / configFile).string();
}

const std::string Utility::getConfigFilePath(const std::string &configFile, bool write)
{
	const std::string workingConfigFile = getWorkConfigFilePath(configFile);
	if (write || Utility::isFileExist(workingConfigFile))
	{
		createDirectory((fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR / APPMESH_WORK_CONFIG_DIR).string(),
						fs::perms::owner_all);
		return workingConfigFile;
	}
	return (fs::path(Utility::getHomeDir()) / APPMESH_WORK_CONFIG_DIR / configFile).string();
}

bool Utility::isDirExist(const std::string &path)
{
	boost::system::error_code ec;
	return fs::exists(path, ec) && fs::is_directory(path, ec);
}

bool Utility::isFileExist(const std::string &path)
{
	boost::system::error_code ec;
	return fs::exists(path, ec) && !fs::is_directory(path, ec);
}

namespace
{
	// Case folds on macOS/Windows so a differently-cased alias of the install tree or /proc cannot slip past; byte-exact elsewhere.
	bool pathPrefixMatch(const std::string &path, const std::string &prefixWithSlash, const std::string &prefixExact)
	{
		const auto equalWithin = [&path](size_t length, const std::string &prefix)
		{
#if defined(__APPLE__) || defined(_WIN32)
			for (size_t i = 0; i < length; i++)
			{
				if (std::tolower(static_cast<unsigned char>(path[i])) != std::tolower(static_cast<unsigned char>(prefix[i])))
					return false;
			}
			return true;
#else
			return path.compare(0, length, prefix) == 0;
#endif
		};
		if (path.size() == prefixExact.size())
			return equalWithin(path.size(), prefixExact);
		// The trailing separator keeps "/opt" from matching "/opt2/...".
		return path.size() > prefixWithSlash.size() && equalWithin(prefixWithSlash.size(), prefixWithSlash);
	}

	// Reflect an open directory fd to its real path (F_GETPATH / /proc/self/fd); empty when the platform cannot.
	std::string reflectDirFdPath(int dirFd)
	{
#if defined(__APPLE__)
		char realPath[4096] // F_GETPATH wants a MAXPATHLEN-sized buffer; larger is fine
		{
		};
		if (::fcntl(dirFd, F_GETPATH, realPath) == 0)
			return realPath;
#else
		char fdLink[32];
		char target[PATH_MAX];
		::snprintf(fdLink, sizeof(fdLink), "/proc/self/fd/%d", dirFd);
		const auto len = ::readlink(fdLink, target, sizeof(target) - 1);
		if (len > 0)
		{
			target[len] = '\0';
			return target;
		}
#endif
		return {};
	}
} // namespace

std::string Utility::filePathNotAllowedMessage(const std::string &allowedBaseDir)
{
	return "File path is not allowed; the allowed base directory is <" + allowedBaseDir + ">";
}

boost::optional<int> Utility::parseFilePermission(const std::string &mode)
{
	if (mode.empty() || mode.size() > 10 || mode.find_first_not_of("0123456789") != std::string::npos)
		return boost::none;
	unsigned long long value = 0;
	for (const char digit : mode)
		value = value * 10 + static_cast<unsigned long long>(digit - '0');
	if (value > 0777)
		return boost::none;
	return static_cast<int>(value);
}

bool Utility::validateFilePath(const std::string &filePath, const std::string &allowedBaseDir)
{
	// Reject null bytes
	if (filePath.find('\0') != std::string::npos)
		return false;
	// Reject ".." path components (component-level check avoids false positives on names like "..hidden")
	for (const auto &component : fs::path(filePath))
	{
		if (component == "..")
			return false;
	}
	// Reject pseudo filesystems (procfs/sysfs/devfs): their files stat as regular size-0 files, so a
	// download would answer 200 empty; pathPrefixMatch folds case, covering differently-cased aliases.
	const auto isPseudoFsPath = [](const std::string &path) {
		for (const char *pseudo : {"/proc", "/sys", "/dev"})
		{
			if (pathPrefixMatch(path, std::string(pseudo) + "/", pseudo))
				return true;
		}
		return false;
	};
	if (isPseudoFsPath(filePath))
		return false;
	// Enforce base-directory jail when configured
	if (!allowedBaseDir.empty() && !isPathTraversalSafe(allowedBaseDir, filePath))
		return false;
	// The daemon's own tree (binaries, TLS keys, bootstrap credentials, registry) is never
	// transferable, whatever the jail allows; the exchange root follows the effective jail
	// (created at startup, so validation stays side-effect free).
	const auto jailDir = allowedBaseDir.empty() ? (fs::path(getHomeDir()) / APPMESH_WORK_DIR).string() : allowedBaseDir;
	const auto inExchange = isPathTraversalSafe((fs::path(jailDir) / APPMESH_WORK_SHARE_DIR).string(), filePath);
	if (isPathTraversalSafe(getHomeDir(), filePath) && !inExchange)
		return false;
	// The pseudo-fs check above is lexical; follow symlinks so a link planted
	// in an allowed tree cannot reach /proc behind a permissive jail.
	boost::system::error_code resolveEc;
	const auto resolvedPath = fs::canonical(filePath, resolveEc);
	if (!resolveEc && isPseudoFsPath(resolvedPath.string()))
		return false;
	return true;
}

int Utility::openFileWithinJail(const std::string &filePath, bool forWrite, const std::string &allowedBaseDir,
								std::string &resolvedOut, bool *rejectedOut, int *dirFdOut)
{
	const static char fname[] = "Utility::openFileWithinJail() ";
	resolvedOut.clear();
	if (rejectedOut)
		*rejectedOut = false;
	if (dirFdOut)
		*dirFdOut = -1;
	// Cheap lexical precheck keeps the caller's validate-then-403 log semantics.
	if (!validateFilePath(filePath, allowedBaseDir))
	{
		if (rejectedOut)
			*rejectedOut = true;
		return -1;
	}

#if defined(_WIN32)
	// Windows offers no fd-to-path reflection, so the lexical check above is the
	// whole gate there (platform limitation; behavior matches the pre-fix code).
	const int fd = ::_open(filePath.c_str(),
						   forWrite ? (_O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY) : (_O_RDONLY | _O_BINARY),
						   _S_IREAD | _S_IWRITE);
	if (fd < 0)
	{
		LOG_ERR << fname << "Failed to open <" << filePath << ">: " << last_error_msg();
		return -1;
	}
	resolvedOut = filePath;
	struct _stat st
	{
	};
	if (forWrite || (_fstat(fd, &st) == 0 && (st.st_mode & _S_IFMT) == _S_IFREG))
		return fd;
	::_close(fd);
	return -1;
#else
	int fd = -1;
	int dirFd = -1;
	std::string exclusiveName; // the O_EXCL name inside the pinned dirFd (cleanup on reject)
	if (forWrite)
	{
		// Create the unique temp name inside its parent directory through a pinned
		// dirfd: the exclusive name then lives in the directory actually walked, so a
		// rejected jail check can drop exactly the file this call just created.
		const fs::path temp(filePath);
		exclusiveName = temp.filename().string();
		dirFd = ::open(temp.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dirFd < 0 || exclusiveName.empty() || exclusiveName == "." || exclusiveName == "..")
		{
			if (dirFd >= 0)
				::close(dirFd);
			return -1;
		}
		fd = ::openat(dirFd, exclusiveName.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
		if (fd < 0)
		{
			::close(dirFd);
			return -1;
		}
	}
	else
	{
		fd = ::open(filePath.c_str(), O_RDONLY | O_CLOEXEC);
		if (fd < 0)
	{
		LOG_ERR << fname << "Failed to open <" << filePath << "> for reading: " << last_error_msg();
		return -1;
	}
		struct stat st
		{
		};
		if (::fstat(fd, &st) != 0)
		{
			LOG_ERR << fname << "Failed to stat <" << filePath << ">: " << last_error_msg();
			::close(fd);
			return -1;
		}
		if (!S_ISREG(st.st_mode))
		{
			// Directories (and anything non-regular) are not transferable payloads.
			LOG_ERR << fname << "Not a regular file, refusing the transfer of <" << filePath << ">";
			::close(fd);
			return -1;
		}
		// A hardlink passes every path gate but still reads the excluded inode; serve single-link files only.
		if (st.st_nlink != 1)
		{
			if (rejectedOut)
				*rejectedOut = true;
			::close(fd);
			return -1;
		}
	}

	// Resolve what the descriptor ACTUALLY landed on and re-run the full jail
	// rules there: the fd pins the inode, so a component swapped to a symlink
	// between the check above and the open cannot hide behind the original name.
	std::string resolved;
#if defined(__APPLE__)
	char realPath[4096] // F_GETPATH wants a MAXPATHLEN-sized buffer; larger is fine
	{
	};
	if (::fcntl(fd, F_GETPATH, realPath) == 0)
		resolved = realPath;
#else
	char fdLink[32];
	char target[PATH_MAX];
	::snprintf(fdLink, sizeof(fdLink), "/proc/self/fd/%d", fd);
	const auto len = ::readlink(fdLink, target, sizeof(target) - 1);
	if (len > 0)
	{
		target[len] = '\0';
		resolved = target;
	}
#endif
	if (resolved.empty() || !validateFilePath(resolved, allowedBaseDir))
	{
		LOG_ERR << fname << "Resolved location <" << resolved << "> of <" << filePath
				<< "> is outside the allowed jail; rejecting the transfer";
		if (rejectedOut)
			*rejectedOut = true;
		if (forWrite && !exclusiveName.empty() && ::unlinkat(dirFd, exclusiveName.c_str(), 0) != 0)
			LOG_ERR << fname << "Failed to unlink rejected temp file <" << exclusiveName << ">: " << last_error_msg();
		::close(fd);
		if (dirFd >= 0)
			::close(dirFd);
		return -1;
	}
	resolvedOut = std::move(resolved);
	if (dirFd >= 0)
	{
		// Hand the pinned parent to an upload commit; otherwise it has no further use.
		if (dirFdOut != nullptr)
			*dirFdOut = dirFd;
		else
			::close(dirFd);
	}
	return fd;
#endif
}

Utility::JailUnlinkStatus Utility::unlinkFileWithinJail(const std::string &filePath, const std::string &allowedBaseDir,
														std::string &resolvedOut)
{
	const static char fname[] = "Utility::unlinkFileWithinJail() ";
	resolvedOut.clear();
	if (!validateFilePath(filePath, allowedBaseDir))
		return JailUnlinkStatus::Rejected;

	const fs::path target(filePath);
	const auto leaf = target.filename().string();
	if (!target.is_absolute() || leaf.empty() || leaf == "." || leaf == "..")
		return JailUnlinkStatus::Failed;

	// Walk every parent component relative to the pinned dirfd (the walk may traverse legitimate symlinks), but the
	// final pinned directory is reflected and re-validated below, so a middle swap outside the jail is rejected first.
	int dirFd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirFd < 0)
	{
		LOG_ERR << fname << "Failed to open root directory: " << last_error_msg();
		return JailUnlinkStatus::Failed;
	}
	for (const auto &component : target.parent_path())
	{
		if (component == "/" || component.empty())
			continue;
		const auto next = ::openat(dirFd, component.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		::close(dirFd);
		if (next < 0)
		{
			LOG_ERR << fname << "Failed to pin parent directory of <" << filePath << ">: " << last_error_msg();
			return JailUnlinkStatus::Failed;
		}
		dirFd = next;
	}

	// The pinned directory decides: re-run the jail rules on its reflected path, then require a regular non-symlink leaf.
	const auto resolvedDir = reflectDirFdPath(dirFd);
	if (resolvedDir.empty())
	{
		::close(dirFd);
		return JailUnlinkStatus::Failed;
	}
	const auto resolvedLeafPath = (fs::path(resolvedDir) / leaf).string();
	if (!validateFilePath(resolvedLeafPath, allowedBaseDir))
	{
		LOG_ERR << fname << "Resolved location <" << resolvedLeafPath << "> of <" << filePath
				<< "> is outside the allowed jail; rejecting the delete";
		::close(dirFd);
		return JailUnlinkStatus::Rejected;
	}
	struct stat st
	{
	};
	if (::fstatat(dirFd, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0)
	{
		::close(dirFd);
		return JailUnlinkStatus::NotFound;
	}
	if (!S_ISREG(st.st_mode))
	{
		// Directories and symlinks are not deletable payloads (the routes always refuse them; the pin only removes the race).
		::close(dirFd);
		return JailUnlinkStatus::NotFound;
	}
	if (::unlinkat(dirFd, leaf.c_str(), 0) != 0)
	{
		LOG_ERR << fname << "Failed to unlink <" << resolvedLeafPath << ">: " << last_error_msg();
		::close(dirFd);
		return JailUnlinkStatus::Failed;
	}
	::close(dirFd);
	resolvedOut = resolvedLeafPath;
	return JailUnlinkStatus::Removed;
}

bool Utility::createDirectoriesWithinJail(const std::string &dirPath, const std::string &allowedBaseDir)
{
	const static char fname[] = "Utility::createDirectoriesWithinJail() ";
	// The not-yet-existing tail is covered by the ancestor-walk inside the check.
	if (!validateFilePath(dirPath, allowedBaseDir))
		return false;

	const fs::path target(dirPath);
	if (!target.is_absolute())
		return false;
	int dirFd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirFd < 0)
	{
		LOG_ERR << fname << "Failed to open root directory: " << last_error_msg();
		return false;
	}
	for (const auto &component : target)
	{
		if (component == "/" || component.empty())
			continue;
		auto next = ::openat(dirFd, component.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (next < 0 && errno == ENOENT)
		{
			// Create the missing component only inside a directory that just passed the jail check on its pinned fd,
			// so a middle directory swapped outside the jail is rejected before any mkdir.
			const auto pinned = reflectDirFdPath(dirFd);
			if (pinned.empty() || !validateFilePath(pinned, allowedBaseDir))
			{
				LOG_ERR << fname << "Resolved parent <" << pinned << "> of <" << dirPath
						<< "> is outside the allowed jail; refusing to create directories";
				::close(dirFd);
				return false;
			}
			if (::mkdirat(dirFd, component.c_str(), 0755) != 0)
			{
				LOG_ERR << fname << "Failed to create <" << component << "> inside the jail: " << last_error_msg();
				::close(dirFd);
				return false;
			}
			next = ::openat(dirFd, component.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		}
		::close(dirFd);
		if (next < 0)
		{
			LOG_ERR << fname << "Failed to pin <" << component << "> of <" << dirPath << ">: " << last_error_msg();
			return false;
		}
		dirFd = next;
	}
	const auto resolvedDir = reflectDirFdPath(dirFd);
	::close(dirFd);
	if (resolvedDir.empty())
		return false;
	// The created tree must sit where the jail said it would.
	return validateFilePath(resolvedDir, allowedBaseDir);
}

bool Utility::createDirectory(const std::string &path, fs::perms perms)
{
	const static char fname[] = "Utility::createDirectory() ";

	if (!isDirExist(path))
	{
		const fs::path directoryPath = fs::path(path);
		if (!fs::create_directories(directoryPath))
		{
			LOG_ERR << fname << "Failed to create directory <" << path << "> with error: " << last_error_msg();
			return false;
		}
		// os::chown(getuid(), getgid(), path, false);
		LOG_DBG << fname << "Created directory <" << path << ">";
		fs::permissions(directoryPath, perms);
	}
	return true;
}

bool Utility::createRecursiveDirectory(const std::string &path, fs::perms perms)
{
	const static char fname[] = "Utility::createRecursiveDirectory() ";
	try
	{
		if (fs::exists(path))
			return true;

		// This is where the crash happens
		if (fs::create_directories(path))
		{
			// Set permissions (ignoring errors if we don't own the file)
			boost::system::error_code ec;
			fs::permissions(path, perms, ec);
			return true;
		}
	}
	catch (const std::exception &e)
	{
		// VITAL: Catch the permission error so the app survives
		LOG_WAR << fname << "Cannot create directory <" << path << ">. Container might be read-only. Error: " << e.what();
	}
	return false;
}

bool Utility::removeDir(const std::string &path)
{
	const static char fname[] = "Utility::removeDir() ";

	boost::system::error_code ec;
	if (fs::exists(path, ec))
	{
		auto removed = fs::remove_all(path, ec);
		if (ec)
		{
			LOG_ERR << fname << "Failed to remove <" << path << "> with error: " << ec.message();
			return false;
		}
		else
		{
			LOG_INF << fname << "removed <" << removed << "> files/directories from <" << path << ">";
			return true;
		}
	}
	return true;
}

void Utility::removeFile(const std::string &path)
{
	const static char fname[] = "Utility::removeFile() ";

	if (path.length() && isFileExist(path))
	{
		if (ACE_OS::unlink(path.c_str()) == 0)
		{
			LOG_DBG << fname << "file <" << path << "> removed";
		}
		else
		{
			LOG_WAR << fname << "Failed to remove file <" << path << "> with error: " << last_error_msg();
		}
	}
}

void Utility::writeFileAtomic(const std::string &path, const std::string &content, uint16_t mode,
							  const std::string &what)
{
	const auto tmp = os::createTmpFile(path, content, mode);
	if (tmp.empty())
		throw std::runtime_error("could not create temporary " + what);
	boost::system::error_code renameError;
	fs::rename(tmp, path, renameError);
	if (renameError)
	{
		removeFile(tmp);
		throw std::runtime_error("failed to replace " + what + ": " + renameError.message());
	}
}

std::string Utility::sha256Hex(const std::string &text)
{
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digestLength = 0;
	if (EVP_Digest(text.data(), text.size(), digest, &digestLength, EVP_sha256(), nullptr) != 1)
		throw std::runtime_error("SHA-256 digest failed");
	static const char hexdigits[] = "0123456789abcdef";
	std::string out;
	out.reserve(digestLength * 2);
	for (unsigned int i = 0; i < digestLength; ++i)
	{
		out.push_back(hexdigits[digest[i] >> 4]);
		out.push_back(hexdigits[digest[i] & 0x0F]);
	}
	return out;
}

bool Utility::runningInContainer()
{
	static const bool isInContainer = []() {
		// Support standard and legacy container markers.
		if (std::ifstream("/.dockerenv").good() ||
			std::ifstream("/run/.dockerenv").good() ||
			std::ifstream("/run/.containerenv").good())
		{
			return true;
		}
		const char *containerRuntime = std::getenv("container");
		if (containerRuntime != nullptr && containerRuntime[0] != '\0')
		{
			return true;
		}

#if defined(__linux__)
		// Detect runtimes without marker files.
		const auto cgroup = Utility::readFileCpp("/proc/self/cgroup");
		static const std::vector<std::string> containerCgroupMarkers = {
			"docker", "kubepods", "containerd", "libpod", "podman", "lxc"};
		return std::any_of(containerCgroupMarkers.begin(), containerCgroupMarkers.end(),
			[&cgroup](const std::string &marker) { return cgroup.find(marker) != std::string::npos; });
#else
		return false;
#endif
	}();

	return isInContainer;
}

void Utility::initLogging(const std::string &name)
{
	std::vector<spdlog::sink_ptr> sinks;

	// Console sink
	auto consoleSink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
	sinks.push_back(consoleSink);

	// Rotating file sink
	if (!name.empty())
	{
		auto logPath = (fs::path(Utility::getHomeDir()) / APPMESH_WORK_DIR / name).string() + ".log";
		constexpr size_t maxFileSize = 50 * 1024 * 1024; // 50MB
		constexpr size_t maxFiles = 5;

		auto fileSink = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(logPath, maxFileSize, maxFiles, false);
		sinks.push_back(fileSink);
	}

	// Create logger
	auto logger = std::make_shared<spdlog::logger>("appmesh", sinks.begin(), sinks.end());
	spdlog::set_default_logger(logger);
	// Flush everything at once: every enabled level reaches the file as it is
	// emitted, so diagnosis during an incident never reads a stale tail.
	logger->flush_on(spdlog::level::trace);

	// Pattern
	// %l = full level name (info/warning/error/debug). %L would print single chars E/D.
	spdlog::set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%t] %l: %v");

	// Log level from env
	auto levelEnv = Utility::getenv("LOG_LEVEL");
	if (!levelEnv.empty())
		setLogLevel(levelEnv);

	LOG_DBG << "Logging process ID: " << getpid();
}

bool Utility::setLogLevel(const std::string &level)
{
	static std::map<std::string, spdlog::level::level_enum> levelMap =
		{
			{"NOTSET", spdlog::level::off},
			{"DEBUG", spdlog::level::debug},
			{"INFO", spdlog::level::info},
			{"WARN", spdlog::level::warn},
			{"ERROR", spdlog::level::err},
			{"CRIT", spdlog::level::critical},
			{"ALERT", spdlog::level::critical},
			{"FATAL", spdlog::level::critical},
			{"EMERG", spdlog::level::critical}};

	auto it = levelMap.find(level);
	if (it != levelMap.end())
	{
		spdlog::set_level(it->second);
		LOG_INF << "Set log level to <" << level << ">";
		return true;
	}
	else
	{
		LOG_ERR << "Unknown log level <" << level << ">";
		return false;
	}
}

unsigned long long Utility::getThreadId()
{
	std::ostringstream oss;
	oss << std::this_thread::get_id();
	return std::stoull(oss.str());
}

void Utility::setThreadName(const std::string &name)
{
#if defined(_WIN32)
	std::wstring wide(name.begin(), name.end());
	SetThreadDescription(GetCurrentThread(), wide.c_str());
#else
	// pthread names are capped at 15 characters plus the terminator.
	const auto capped = name.substr(0, 15);
#if defined(__APPLE__)
	pthread_setname_np(capped.c_str());
#else
	pthread_setname_np(pthread_self(), capped.c_str());
#endif
#endif
}

std::string Utility::encode64(const std::string &val)
{
	using namespace boost::archive::iterators;
	using It = base64_from_binary<transform_width<std::string::const_iterator, 6, 8>>;
	auto tmp = std::string(It(std::begin(val)), It(std::end(val)));
	return tmp.append((3 - val.size() % 3) % 3, '=');
}

std::string Utility::decode64(const std::string &val)
{
	using namespace boost::archive::iterators;
	using It = transform_width<binary_from_base64<std::string::const_iterator>, 8, 6>;

	// Only a trailing '=' run may pad the final quantum; '=' anywhere else, or a
	// length that leaves a lone character, is malformed and must fail instead
	// of decoding to shifted garbage.
	size_t padding = 0;
	while (padding < 2 && val.size() > padding && val[val.size() - 1 - padding] == '=')
		++padding;
	if (padding > 0 && val.size() % 4 != 0)
		throw std::invalid_argument("decode64: padded base64 length must be a multiple of 4");
	if (val.find('=') != std::string::npos && val.find('=') < val.size() - padding)
		throw std::invalid_argument("decode64: padding is only valid at the end of the value");
	if (val.size() % 4 == 1)
		throw std::invalid_argument("decode64: invalid base64 length");

	const std::string stripped = val.substr(0, val.size() - padding);
	std::string decoded(It(std::begin(stripped)), It(std::end(stripped)));
	// The iterators zero-fill the final partial quantum, so the exact decoded
	// length is the pre-encoding length (4 chars -> 3 bytes, 2 -> 1, 3 -> 2).
	// Resizing instead of trimming NUL bytes keeps payloads that legitimately
	// end in NUL intact; trimming used to truncate them silently.
	const size_t expected = stripped.size() * 6 / 8;
	if (decoded.size() < expected)
		throw std::invalid_argument("decode64: truncated base64 value");
	decoded.resize(expected);
	return decoded;
}

std::string Utility::encodeURIComponent(const std::string &str)
{
	std::ostringstream escaped;
	escaped.fill('0');
	escaped << std::hex;

	for (char c : str)
	{
		// JavaScript's encodeURIComponent escapes all characters except:
		// A-Z a-z 0-9 - _ . ! ~ * ' ( )
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '!' ||
			c == '~' || c == '*' || c == '\'' || c == '(' || c == ')')
		{
			escaped << c;
		}
		else
		{
			escaped << std::uppercase;
			escaped << '%' << std::setw(2) << int((unsigned char)c);
			escaped << std::nouppercase;
		}
	}

	return escaped.str();
}

std::string Utility::decodeURIComponent(const std::string &encoded)
{
	std::string result;
	size_t i = 0;

	while (i < encoded.size())
	{
		if (encoded[i] == '%')
		{
			if (i + 2 < encoded.size() && std::isxdigit(static_cast<unsigned char>(encoded[i + 1])) && std::isxdigit(static_cast<unsigned char>(encoded[i + 2])))
			{
				int value = std::stoi(encoded.substr(i + 1, 2), nullptr, 16);
				result += static_cast<char>(value);
				i += 3;
			}
			else
			{
				throw std::invalid_argument("URI malformed");
			}
		}
		else
		{
			result += encoded[i];
			i++;
		}
	}

	return result;
}

std::string Utility::decodeHeaderFilePath(const std::string &val)
{
	const static char fname[] = "Utility::decodeHeaderFilePath() ";
	if (val.find('%') == std::string::npos)
	{
		return val;
	}
	try
	{
		return decodeURIComponent(val);
	}
	catch (const std::exception &e)
	{
		LOG_WAR << fname << "malformed percent escape in header value, keep raw: " << e.what();
		return val;
	}
}

std::string Utility::readFile(const std::string &path)
{
	const static char fname[] = "Utility::readFile() ";

	FILE *file = ::fopen(path.c_str(), "r");
	if (nullptr == file)
	{
		if (!startWith(path, "/proc/"))
			LOG_WAR << fname << "Failed to open file <" << path << "> with error: " << last_error_msg();
		return "";
	}

	// Use a buffer to read the file in BUFSIZ
	// chunks and append it to the string we return.
	//
	// NOTE: We aren't able to use fseek() / ftell() here
	// to find the file size because these functions don't
	// work properly for in-memory files like /proc/*/stat.
	char *buffer = new char[BUFSIZ];
	std::string result;

	while (true)
	{
		std::size_t read = ::fread(buffer, 1, BUFSIZ, file);

		if (::ferror(file))
		{
			// NOTE: ferror() will not modify errno if the stream
			// is valid, which is the case here since it is open.
			LOG_ERR << fname << "Failed to read file <" << path << "> with error: " << last_error_msg();
			delete[] buffer;
			::fclose(file);
			return "";
		}

		result.append(buffer, read);

		if (read != BUFSIZ)
		{
			assert(feof(file));
			break;
		}
	};

	::fclose(file);
	delete[] buffer;
	return result;
}

std::string Utility::readFileCpp(const std::string &path)
{
	const static char fname[] = "Utility::readFileCPP() ";

	std::ifstream file(path.c_str(), std::ios::in | std::ios::binary);
	if (!file)
	{
		LOG_WAR << fname << "Cannot open file <" << path << ">";
		return std::string();
	}

	std::string content;

	// Try to reserve size if this is a regular file
	file.seekg(0, std::ios::end);
	const std::streamoff size = file.tellg();
	if (size > 0)
		content.reserve(static_cast<size_t>(size));
	file.seekg(0, std::ios::beg);

	content.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());

	return content;
}

std::string Utility::localEncodingToUtf8(const std::string &ansi)
{
	// POSIX: already UTF-8
	return ansi;
}

// TODO: use ICU for detectAndConvertToUTF8
/*
#include <unicode/ucsdet.h>
#include <unicode/ucnv.h>

std::string detectAndConvertToUTF8(const std::string& input) {
	UErrorCode status = U_ZERO_ERROR;
	UCharsetDetector* detector = ucsdet_open(&status);

	ucsdet_setText(detector, input.c_str(), input.length(), &status);
	const UCharsetMatch* match = ucsdet_detect(detector, &status);

	if (match) {
		const char* encoding = ucsdet_getName(match, &status);
		// Convert using ICU converter
		UConverter* conv = ucnv_open(encoding, &status);
		// ... conversion code
	}

	ucsdet_close(detector);
	return result;
}
*/
// Helper function to validate UTF-8
// Helper function to convert from specific codepage to UTF-8
std::string Utility::readFileCpp(const std::string &path, long *position, long maxSize, bool readLine)
{
	const static char fname[] = "Utility::readFileCPP() ";

	if (!Utility::isFileExist(path))
	{
		LOG_WAR << fname << "File <" << path << "> does not exist";
		return std::string();
	}

	std::ifstream fileStream(path, std::ios::in | std::ios::binary);
	if (!fileStream.is_open())
	{
		LOG_ERR << fname << "Failed to open file <" << path << ">";
		return std::string();
	}

	// Get file size
	fileStream.seekg(0, std::ios::end);
	const std::streampos fileSize = fileStream.tellg();
	if (fileSize == std::streampos(-1))
	{
		LOG_ERR << fname << "Failed to get size of file <" << path << ">";
		return std::string();
	}

	// Validate position
	if (position && *position > fileSize)
	{
		throw std::invalid_argument(Utility::stringFormat("Invalid position <%ld>, file size: <%ld>", *position, static_cast<long>(fileSize)));
	}

	fileStream.clear();

	// Set read position
	if (position && *position >= 0)
		fileStream.seekg(*position);
	else
		fileStream.seekg(0, std::ios::beg);
	if (!fileStream.good())
	{
		LOG_ERR << fname << "Failed to seek to read position in file <" << path << ">";
		return std::string();
	}

	std::string result;

	if (maxSize >= 0)
	{
		// Forward reading
		size_t readSize = (maxSize == 0) ? static_cast<size_t>(fileSize) : std::min(static_cast<size_t>(maxSize), static_cast<size_t>(fileSize));

		if (readLine)
		{
			std::string line;
			if (std::getline(fileStream, line))
			{
				result = line.substr(0, readSize);
			}
		}
		else
		{
			result.resize(readSize);
			fileStream.read(&result[0], readSize);
			result.resize(fileStream.gcount()); // Adjust to actual bytes read
		}
	}
	else
	{
		// Reverse reading
		size_t readSize = std::min(static_cast<size_t>(-maxSize), static_cast<size_t>(fileSize));

		// Adjust position for reverse reading
		if (position && *position == 0)
		{
			if (!fileStream.seekg(0, std::ios::end))
			{
				LOG_ERR << fname << "Failed to seek to end of file <" << path << "> for reverse reading";
				return std::string();
			}
		}

		const std::streampos endPos = fileStream.tellg();
		if (endPos == std::streampos(-1))
		{
			LOG_ERR << fname << "Failed to get current position in file <" << path << ">";
			return std::string();
		}

		if (readLine)
		{
			// Reverse line reading
			result.reserve(readSize);
			size_t bytesRead = 0;
			while (fileStream.tellg() > 0 && bytesRead < readSize)
			{
				if (!fileStream.seekg(-1, std::ios::cur))
				{
					break;
				}

				int c = fileStream.get();
				if (c == EOF || c == '\n')
				{
					break;
				}

				result.push_back(static_cast<char>(c));
				if (!fileStream.seekg(-1, std::ios::cur))
				{
					break;
				}

				++bytesRead;
			}
			std::reverse(result.begin(), result.end());
		}
		else
		{
			// Reverse block reading
			if (endPos > static_cast<std::streamoff>(readSize))
			{
				if (!fileStream.seekg(-static_cast<std::streamoff>(readSize), std::ios::end))
				{
					LOG_ERR << fname << "Failed to seek in file <" << path << "> for reverse reading";
					return std::string();
				}
			}
			else
			{
				if (!fileStream.seekg(0, std::ios::beg))
				{
					LOG_ERR << fname << "Failed to seek to beginning of file <" << path << ">";
					return std::string();
				}
				readSize = static_cast<size_t>(endPos);
			}

			result.resize(readSize);
			if (!fileStream.read(&result[0], readSize))
			{
				LOG_ERR << fname << "Failed to read content of file <" << path << ">";
				return std::string();
			}
			result.resize(fileStream.gcount());
		}
	}

	// Update position
	if (position)
	{
		const std::streampos currentPos = fileStream.tellg();
		if (currentPos == std::streampos(-1))
		{
			// If we can't get the position, estimate it
			*position = *position + static_cast<long>(result.size());
		}
		else
		{
			*position = static_cast<long>(currentPos);
		}
	}

	return fileBytesToUtf8(result);
}

std::string Utility::shortID()
{
	static std::atomic<uint16_t> counter{0};
	static const uint16_t salt = std::random_device{}() & 0xFFFF; // process unique salt

	const auto now = std::chrono::system_clock::now().time_since_epoch();
	uint64_t millis = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();

	// 64-bit: time(42) + salt(16) + counter(6)
	uint64_t id = (millis << 22) | (uint64_t(salt) << 6) | (counter++ & 0x3F);

	// base62 encode
	static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	std::string out;
	while (id > 0)
	{
		out.push_back(alphabet[id % 62]);
		id /= 62;
	}
	std::reverse(out.begin(), out.end());
	return out;
}

std::string Utility::uuid()
{
	// Generate UUID
	ACE_Utils::UUID uuid;
	ACE_Utils::UUID_GENERATOR::instance()->generate_UUID(uuid);

	// Convert to string
	const auto *uuid_str = uuid.to_string();
	if (uuid_str == nullptr)
	{
		return shortID();
	}

	// Remove hyphens
	std::string result = uuid_str->c_str();
	result.erase(std::remove(result.begin(), result.end(), '-'), result.end());

	return result;
}

bool Utility::createPidFile()
{
	const static char fname[] = "Utility::createPidFile() ";

	// https://stackoverflow.com/questions/5339200/how-to-create-a-single-instance-application-in-c-or-c
	// https://stackoverflow.com/questions/65738650/c-create-a-pid-file-using-system-call
	const auto pidFile = (fs::path(Utility::getHomeDir()) / PID_FILE).string();

	int fd = open(pidFile.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0666);
	if (fd < 0)
	{
		std::cerr << fname << "Failed to create PID file [" << pidFile << "]: " << last_error_msg() << std::endl;
		return false;
	}

	if (flock(fd, LOCK_EX | LOCK_NB) == 0)
	{
		std::cout << fname << "New process running. PID file locked: " << pidFile << std::endl;
		std::string pid = std::to_string(getpid());
		if (write(fd, pid.c_str(), pid.length()) <= 0)
		{
			std::cerr << fname << "Failed to write PID to file [" << pidFile << "]: " << last_error_msg() << std::endl;
			close(fd);
			return false;
		}
		return true;
	}
	else
	{
		if (ACE_OS::last_error() == EWOULDBLOCK)
		{
			std::cerr << fname << "Process already running. PID file locked: " << pidFile << std::endl;
		}
		else
		{
			std::cerr << fname << "Failed to lock PID file [" << pidFile << "]: " << last_error_msg() << std::endl;
		}
		close(fd);
		return false;
	}
}

void Utility::addExtraAppTimeReferStr(nlohmann::json &appJson)
{
	// append extra string format for time values
	Utility::appendStrTimeAttr(appJson, JSON_KEY_APP_register_time);
	Utility::appendStrTimeAttr(appJson, JSON_KEY_APP_start_time);
	Utility::appendStrTimeAttr(appJson, JSON_KEY_APP_end_time);
	Utility::appendStrTimeAttr(appJson, JSON_KEY_APP_last_start);
	Utility::appendStrTimeAttr(appJson, JSON_KEY_APP_last_exit);
	Utility::appendStrTimeAttr(appJson, JSON_KEY_APP_next_start_time);
	if (HAS_JSON_FIELD(appJson, JSON_KEY_APP_daily_limitation))
	{
		Utility::appendStrDayTimeAttr(appJson.at(JSON_KEY_APP_daily_limitation), JSON_KEY_DAILY_LIMITATION_daily_start);
		Utility::appendStrDayTimeAttr(appJson.at(JSON_KEY_APP_daily_limitation), JSON_KEY_DAILY_LIMITATION_daily_end);
	}
}

void Utility::initDateTimeZone(const std::string &posixTimezone, bool writeLog)
{
	const auto &zone = DateTime::initOutputFormatPosixZone(posixTimezone);
	if (writeLog)
	{
		LOG_INF << "Set timezone to: " << zone->to_posix_string();
	}
}

std::vector<std::string> Utility::splitString(const std::string &source, const std::string &splitFlag)
{
	std::vector<std::string> result;
	std::string::size_type pos1, pos2;
	pos2 = source.find(splitFlag);
	pos1 = 0;
	while (std::string::npos != pos2)
	{
		std::string str = stdStringTrim(source.substr(pos1, pos2 - pos1));
		if (str.length() > 0)
			result.push_back(std::move(str));

		pos1 = pos2 + splitFlag.size();
		pos2 = source.find(splitFlag, pos1);
	}
	if (pos1 != source.length())
	{
		std::string str = stdStringTrim(source.substr(pos1));
		if (!str.empty())
			result.push_back(std::move(str));
	}
	return result;
}

bool Utility::startWith(const std::string &str, const std::string &prefix)
{
	// https://luodaoyi.com/p/cpp-std-startwith-endwith.html
	if (&str == &prefix)
		return true;
	const std::string::size_type big_size = str.size();
	const std::string::size_type small_size = prefix.size();
	const bool valid_ = (big_size >= small_size);
	const bool starts_with_ = (str.compare(0, small_size, prefix) == 0);
	return valid_ && starts_with_;
}

bool Utility::endWith(const std::string &str, const std::string &postfix)
{
	if (&str == &postfix)
		return true;
	const std::string::size_type big_size = str.size();
	const std::string::size_type small_size = postfix.size();
	const bool valid_ = (big_size >= small_size);
	const bool ends_with_ = (str.compare(big_size - small_size, small_size, postfix) == 0);
	return valid_ && ends_with_;
}

size_t Utility::charCount(const std::string &str, char c)
{
	return static_cast<size_t>(std::count(str.begin(), str.end(), c));
}

std::string Utility::stringReplace(const std::string &strBase, const std::string &strSrc, const std::string &strDst, int startPos)
{
	std::string str = strBase;
	std::string::size_type position = startPos;
	std::string::size_type srcLen = strSrc.size();
	std::string::size_type dstLen = strDst.size();

	while ((position = str.find(strSrc, position)) != std::string::npos)
	{
		str.replace(position, srcLen, strDst);
		position += dstLen;
	}
	return str;
}

void Utility::getEnvironmentSize(const std::map<std::string, std::string> &envMap, int &totalEnvSize, int &totalEnvArgs)
{
	totalEnvSize = 0;
	totalEnvArgs = 0;

	for (const auto &kv : envMap)
	{
		// length of "KEY=VALUE\0"
		totalEnvSize += static_cast<int>(kv.first.length() + kv.second.length() + 2); // add 2 for = and terminator
		totalEnvArgs++;
	}

	// Add safety margin: 20% more, min 256 entries and 4KB
	totalEnvArgs += std::max(256, totalEnvArgs / 5);
	totalEnvSize += std::max(4096, totalEnvSize / 5);
}

void Utility::applyFilePermission(const std::string &file, HttpHeaderMap headers, int fd)
{
	const static char fname[] = "Utility::applyFilePermission() ";

	if (fd < 0 && !Utility::isFileExist(file))
	{
		return;
	}

	auto userIt = headers.find(HTTP_HEADER_KEY_file_user);
	auto groupIt = headers.find(HTTP_HEADER_KEY_file_group);
	if (userIt != headers.end() && groupIt != headers.end() &&
		!userIt->second.empty() && !groupIt->second.empty())
	{
		if (Utility::runningInContainer())
		{
			// A container upload is created by the fixed daemon identity. Do not
			// transfer it to a host/client identity that may be absent or unreadable.
			LOG_DBG << fname << "Ignoring remote owner <" << userIt->second << ":" << groupIt->second
					<< "> for container file <" << file << ">";
		}
		else
		{
			try
			{
				// Use the verified fd when there is one: a path swapped after the jail check cannot redirect the change.
				if (fd >= 0)
					os::fchown(fd, userIt->second, groupIt->second);
				else
					os::chown(file, userIt->second, groupIt->second);
			}
			catch (...)
			{
				LOG_WAR << fname << "Invalid user/group ID value: " << userIt->second << "/" << groupIt->second;
			}
		}
	}

	auto modeIt = headers.find(HTTP_HEADER_KEY_file_mode);
	if (modeIt != headers.end() && !modeIt->second.empty())
	{
		// Strict decimal bits only: an octal-style text ("755") or trailing garbage
		// is rejected here instead of being reinterpreted as another permission.
		const auto parsedMode = Utility::parseFilePermission(modeIt->second);
		if (!parsedMode)
		{
			LOG_WAR << fname << "Invalid file mode value: " << modeIt->second;
			return;
		}
		int mode = *parsedMode;
		if (Utility::runningInContainer())
			mode |= 0400; // Keep uploads readable by the fixed daemon owner.
#if !defined(_WIN32)
		if (fd >= 0)
			os::fileChmodFd(fd, static_cast<uint16_t>(mode));
		else
#endif
			os::fileChmod(file, static_cast<uint16_t>(mode));
	}
}

std::string Utility::getenv(const std::string &envName, const std::string &defaultValue)
{
	const char *val = ACE_OS::getenv(envName.data());
	if (val == nullptr || val[0] == '\0')
		return defaultValue;

	return val;
}

std::string Utility::getenvTrimmed(const std::string &envName, const std::string &defaultValue)
{
	return stdStringTrim(getenv(envName, defaultValue));
}

std::map<std::string, std::string> Utility::getenvs()
{
	std::map<std::string, std::string> env;

	extern char **environ;
	for (char **current = environ; *current; ++current)
	{
		std::string entry(*current);
		auto pos = entry.find('=');
		if (pos != std::string::npos)
		{
			env.emplace(entry.substr(0, pos), entry.substr(pos + 1));
		}
	}

	return env;
}

bool Utility::secureCompare(const std::string &a, const std::string &b)
{
	// Length comparison must happen first to avoid buffer overruns
	if (a.size() != b.size())
		return false;

	// Use OpenSSL's constant-time comparison (already linked)
	return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string Utility::toHex(const unsigned char *data, size_t size)
{
	// Lowercase digests match what callers persist and compare.
	static const char *digits = "0123456789abcdef";
	std::string result;
	result.reserve(size * 2);
	for (size_t i = 0; i < size; ++i)
	{
		result.push_back(digits[data[i] >> 4]);
		result.push_back(digits[data[i] & 0x0F]);
	}
	return result;
}

std::string Utility::stringFormat(const char *fmt_str, ...)
{
	// https://stackoverflow.com/questions/2342162/stdstring-formatting-like-sprintf
	int final_n, n = ((int)strlen(fmt_str)) * 2 + 1; /* Reserve two times as much as the length of the fmt_str */
	std::unique_ptr<char[]> formatted;
	va_list ap;
	while (true)
	{
		formatted.reset(new char[n]); /* Wrap the plain char array into the unique_ptr */
		va_start(ap, fmt_str);
		final_n = vsnprintf(&formatted[0], n, fmt_str, ap);
		va_end(ap);
		if (final_n < 0 || final_n >= n)
			n += abs(final_n - n + 1);
		else
			break;
	}
	return std::string(formatted.get());
}

std::string Utility::strTolower(std::string s)
{
	std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c)
				   { return std::tolower(c); });
	return s;
}

std::vector<std::string> Utility::str2argv(const std::string &commandLine)
{
	// https://stackoverflow.com/questions/1511797/convert-string-to-argv-in-c
	// backup: https://stackoverflow.com/questions/1706551/parse-string-into-argv-argc
	return boost::program_options::split_unix(commandLine);
}

nlohmann::json Utility::text2json(const std::string &str)
{
	nlohmann::json result;
	result[REST_TEXT_MESSAGE_JSON_KEY] = std::string(str);
	return result;
}

// Infer bool/null/number from plain scalar text; anything else stays string.
// yamlToJson applies this to unquoted scalars only, and jsonToYaml quotes
// strings whose text would land here as a non-string so a reload round-trip
// keeps their type.
static nlohmann::json plainScalarToJson(const std::string &scalar)
{
	if (scalar == "true")
		return true;
	if (scalar == "false")
		return false;
	if (scalar == "null")
		return nullptr;
	if (Utility::isNumber(scalar))
	{
		try
		{
			if (!scalar.empty() && scalar[0] == '-')
				return std::stoll(scalar);
			return std::stoull(scalar);
		}
		catch (const std::out_of_range &)
		{
			// Preserve exact integer text instead of demoting to double.
			return Utility::stdStringTrim(scalar);
		}
	}
	if (Utility::isDouble(scalar))
	{
		try
		{
			return std::stod(scalar);
		}
		catch (const std::exception &)
		{
			// Out-of-range magnitude (long digit runs) or a form isDouble accepts
			// but stod rejects (a lone ".") throws; keep the exact text as a
			// string instead of aborting daemon startup.
			return Utility::stdStringTrim(scalar);
		}
	}
	return Utility::stdStringTrim(scalar);
}

// Quoted scalars carry the non-specific tag "!": the author forced a string,
// so bool/null/number inference applies to plain scalars only.
static nlohmann::json scalarNodeToJson(const YAML::Node &node)
{
	if (node.Tag() == "!")
		return Utility::stdStringTrim(node.Scalar());
	return plainScalarToJson(node.Scalar());
}

std::string Utility::jsonToYaml(const nlohmann::json &j, std::shared_ptr<YAML::Emitter> out)
{
	if (out == nullptr)
	{
		out = std::make_shared<YAML::Emitter>();
	}

	if (j.is_object())
	{
		*out << YAML::BeginMap;
		for (auto it = j.begin(); it != j.end(); ++it)
		{
			*out << YAML::Key << it.key();
			jsonToYaml(it.value(), out);
		}
		*out << YAML::EndMap;
	}
	else if (j.is_array())
	{
		*out << YAML::BeginSeq;
		for (const auto &element : j)
		{
			jsonToYaml(element, out);
		}
		*out << YAML::EndSeq;
	}
	else if (j.is_boolean())
	{
		*out << j.get<bool>();
	}
	else if (j.is_number_integer())
	{
		*out << j.get<int64_t>();
	}
	else if (j.is_number_unsigned())
	{
		*out << j.get<uint64_t>();
	}
	else if (j.is_number_float())
	{
		*out << j.get<double>();
	}
	else if (j.is_null())
	{
		*out << YAML::Null;
	}
	else
	{
		// String
		std::string str = j.get<std::string>();
		if (containsSpecialCharacters(str))
		{
			*out << YAML::Literal << str;
		}
		else if (!plainScalarToJson(str).is_string())
		{
			// Quote text that would otherwise re-parse as bool/null/number on
			// the next yamlToJson load, e.g. app env "true" (Application::save).
			*out << YAML::DoubleQuoted << str;
		}
		else
		{
			*out << str;
		}
	}

	return out->c_str(); // Return the YAML string
}

nlohmann::json Utility::yamlToJson(const YAML::Node &node)
{
	nlohmann::json result;

	if (node.IsNull())
	{
		result = nullptr;
	}
	else if (node.IsMap())
	{
		result = nlohmann::json::object();
		for (const auto &pair : node)
		{
			const std::string key = pair.first.as<std::string>();
			if (pair.second.IsNull())
			{
				result[key] = nullptr;
			}
			else if (pair.second.IsScalar())
			{
				result[key] = scalarNodeToJson(pair.second);
			}
			else
			{
				result[key] = yamlToJson(pair.second);
			}
		}
	}
	else if (node.IsSequence())
	{
		result = nlohmann::json::array();
		for (const auto &element : node)
		{
			result.push_back(yamlToJson(element));
		}
	}
	else if (node.IsScalar())
	{
		result = scalarNodeToJson(node);
	}
	else
	{
		LOG_ERR << "Failed to parse YAML node: " << node;
	}

	return result;
}

std::string Utility::escapeCommandLine(const std::string &input)
{
	std::string output;
	for (char c : input)
	{
		switch (c)
		{
		case '\'':
			output += "\\'";
			break;
		case '\"':
			output += "\\\"";
			break;
		case '\\':
			output += "\\\\";
			break;
		default:
			output += c;
		}
	}
	return output;
}

std::string Utility::maskSecret(const std::string &secret, size_t visibleChars, const std::string &mask)
{
	const size_t length = secret.length();

	if (length <= static_cast<size_t>(visibleChars * 2))
		return std::string(3, '*');

	std::string result;
	result.reserve(visibleChars * 2 + mask.length());

	result.append(secret, 0, visibleChars);
	result.append(mask);
	result.append(secret, length - visibleChars, visibleChars);

	return result;
}

#define _XPLATSTR(x) x
namespace web
{
	namespace http
	{
#define _METHODS
#define DAT(a, b) const method methods::a = b;
#include "http_constants.dat"
#undef _METHODS
#undef DAT

#define _HEADER_NAMES
#define DAT(a, b) const std::string header_names::a = _XPLATSTR(b);
#include "http_constants.dat"
#undef _HEADER_NAMES
#undef DAT

#define _MIME_TYPES
#define DAT(a, b) const std::string mime_types::a = _XPLATSTR(b);
#include "http_constants.dat"
#undef _MIME_TYPES
#undef DAT

// This is necessary for Linux because of a bug in GCC 4.7
#define _PHRASES
#define DAT(a, b, c) const status_code status_codes::a;
#include "http_constants.dat"
#undef _PHRASES
#undef DAT
	}
}

NotFoundException::NotFoundException(const char *what) noexcept : std::logic_error(what)
{
}

NotFoundException::NotFoundException(const std::string &what) noexcept : std::logic_error(what)
{
}

static thread_local std::string g_errorMessage;

const char *last_error_msg()
{
	// Get the last error code
	int err_code = ACE_OS::last_error();

	// Retrieve the corresponding error message
	const char *error_message = ACE_OS::strerror(err_code);

	// Check if the error message is valid
	if (error_message && *error_message)
	{
		g_errorMessage.assign(error_message); // Use assign to minimize allocations
	}
	else
	{
		g_errorMessage.assign("Unknown error"); // Assign a fallback error message
	}

	// Return a pointer to the internal buffer of the thread-local string
	return g_errorMessage.c_str();
}

namespace Global
{
	ACE_SSL_Context *getClientSSL()
	{
		static ACE_SSL_Context sslContext;
		return &sslContext;
	}
}

// Restored functions used internally by other Utility methods

bool Utility::isDouble(const std::string &str)
{
	std::string s = str;
	if (s.empty())
		return false;

	// Handle optional leading sign
	size_t start = (s[0] == '-' || s[0] == '+') ? 1 : 0;
	if (start == 1 && s.size() == 1)
		return false; // Only a sign

	bool decimalPointSeen = false;
	for (size_t i = start; i < s.size(); ++i)
	{
		if (s[i] == '.')
		{
			if (decimalPointSeen)
				return false; // Multiple decimal points
			decimalPointSeen = true;
		}
		else if (!std::isdigit(s[i]))
		{
			return false;
		}
	}
	return true;
}


bool Utility::isPathTraversalSafe(const std::string &baseDir, const std::string &filePath)
{
	boost::system::error_code ec;

	// Resolve the allowed base directory — must exist and be canonical.
	fs::path canonicalBase = fs::canonical(fs::path(baseDir), ec);
	if (ec)
	{
		return false;
	}

	fs::path file(filePath);

	// Try to canonicalize the full path directly (works when file already exists).
	fs::path resolvedPath = fs::canonical(file, ec);
	if (ec)
	{
		// File does not exist yet (e.g. upload target). Walk up to find the nearest
		// existing ancestor, canonicalize it, then re-append the remaining components.
		// This allows uploads to new subdirectories within the allowed base.
		fs::path remaining;
		fs::path ancestor = std::move(file);
		while (!ancestor.empty())
		{
			fs::path parent = ancestor.parent_path();
			if (parent == ancestor)
				break; // reached root
			remaining = ancestor.filename() / remaining;
			ancestor = std::move(parent);
			fs::path canonicalAncestor = fs::canonical(ancestor, ec);
			if (!ec)
			{
				resolvedPath = canonicalAncestor / remaining;
				break;
			}
		}
		if (ec)
		{
			// No existing ancestor found — reject.
			return false;
		}
	}

	// Ensure resolvedPath starts with canonicalBase (prefix check).
	// Append trailing separator to base so "/opt" does not match "/opt2/…".
	std::string baseStr = canonicalBase.string();
	if (baseStr.back() != fs::path::preferred_separator)
	{
		baseStr += fs::path::preferred_separator;
	}
	std::string resolvedStr = resolvedPath.string();

	// Allow exact match to base dir itself or any path inside it; the compare folds case on macOS/Windows
	// (pathPrefixMatch) so a differently-cased alias cannot dodge the exclusion checks built on this.
	if (!pathPrefixMatch(resolvedStr, baseStr, canonicalBase.string()))
	{
		return false;
	}

	return true;
}


namespace
{
	// Encoding detection candidates in priority order, shared by all platforms:
	// Windows converts through the code page, POSIX through the iconv name.
	// GB18030 catches the 4-byte sequences strict GBK rejects and must precede
	// EUC-KR because glibc's EUC-KR accepts raw C1 control bytes. CP_ACP
	// (code page 0) has no portable POSIX equivalent and is skipped there.
	struct EncodingCandidate
	{
		unsigned int codepage;
		const char *iconvName;
	};

	const EncodingCandidate ENCODING_CANDIDATES[] = {
		{936, "GBK"},		 // GBK/GB2312 (Simplified Chinese)
		{950, "BIG5"},		 // Big5 (Traditional Chinese)
		{932, "SHIFT_JIS"},	 // Shift-JIS (Japanese)
		{54936, "GB18030"},	 // GB18030 (4-byte extensions GBK rejects)
		{949, "EUC-KR"},	 // EUC-KR (Korean)
		{1252, "CP1252"},	 // Windows-1252 (Western European)
		{1251, "CP1251"},	 // Windows-1251 (Cyrillic)
		{0, nullptr}		 // CP_ACP: system default ANSI code page (Windows only)
	};

	// Outcome of one strict iconv conversion attempt.
	enum IconvOutcome
	{
		ICONV_REJECTED,	 // invalid byte sequence: candidate does not match
		ICONV_ACCEPTED,	 // whole buffer converted
		ICONV_SPLIT_TAIL // valid except an incomplete multi-byte tail (EINVAL)
	};

	// Convert input from fromCode to UTF-8 strictly (no //TRANSLIT): the first
	// invalid sequence rejects the candidate. On ICONV_SPLIT_TAIL output holds
	// the converted prefix and tailBytes the count of unconverted trailing bytes.
	IconvOutcome iconvToUtf8(const std::string &input, const char *fromCode, std::string &output, size_t &tailBytes)
	{
		output.clear();
		tailBytes = 0;

		iconv_t cd = iconv_open("UTF-8", fromCode);
		if (cd == reinterpret_cast<iconv_t>(-1))
		{
			return ICONV_REJECTED; // encoding unavailable on this system
		}

		// Every candidate maps one input byte to at most three UTF-8 bytes.
		std::string out(input.size() * 3 + 4, '\0');
// iconv's inbuf parameter is `char **` on glibc, but `const char **` on
// standalone GNU libiconv.
#if defined(_LIBICONV_VERSION) && !defined(__GLIBC__)
		const char *inPtr = input.data();
#else
		char *inPtr = const_cast<char *>(input.data());
#endif
		size_t inLeft = input.size();
		char *outPtr = &out[0];
		size_t outLeft = out.size();

		IconvOutcome outcome = ICONV_ACCEPTED;
		while (inLeft > 0)
		{
			if (iconv(cd, &inPtr, &inLeft, &outPtr, &outLeft) != static_cast<size_t>(-1))
			{
				break; // all input consumed
			}
			if (errno == EINVAL)
			{
				outcome = ICONV_SPLIT_TAIL;
				break;
			}
			if (errno != E2BIG)
			{
				outcome = ICONV_REJECTED;
				break;
			}
			// Should not happen with the 3x reserve; grow and continue.
			const size_t used = static_cast<size_t>(outPtr - &out[0]);
			out.resize(out.size() * 2);
			outPtr = &out[0] + used;
			outLeft = out.size() - used;
		}
		iconv_close(cd);

		if (outcome == ICONV_REJECTED)
		{
			return ICONV_REJECTED;
		}
		tailBytes = inLeft;
		out.resize(out.size() - outLeft);
		output.swap(out);
		return outcome;
	}

	// Length of the UTF-8 sequence starting at input[i] (0 for a stray byte or
	// a truncated tail), and whether its continuation bytes are valid.
	std::pair<size_t, bool> utf8SequenceAt(const std::string &input, size_t i)
	{
		const unsigned char lead = static_cast<unsigned char>(input[i]);
		size_t len = 0;
		if (lead < 0x80)
			len = 1;
		else if ((lead & 0xE0) == 0xC0)
			len = 2;
		else if ((lead & 0xF0) == 0xE0)
			len = 3;
		else if ((lead & 0xF8) == 0xF0)
			len = 4;
		if (len == 0 || i + len > input.size())
			return std::make_pair(size_t(0), false);
		for (size_t j = 1; j < len; ++j)
		{
			if ((static_cast<unsigned char>(input[i + j]) & 0xC0) != 0x80)
				return std::make_pair(size_t(0), false);
		}
		return std::make_pair(len, true);
	}

	// Count of valid multi-byte sequences and the bytes they cover: evidence
	// that a buffer is UTF-8 text with stray binary bytes.
	std::pair<size_t, size_t> utf8MultibyteEvidence(const std::string &input)
	{
		size_t count = 0, covered = 0;
		for (size_t i = 0; i < input.size();)
		{
			const auto sequence = utf8SequenceAt(input, i);
			if (sequence.first > 1 && sequence.second)
			{
				++count;
				covered += sequence.first;
			}
			i += sequence.first > 0 ? sequence.first : 1;
		}
		return std::make_pair(count, covered);
	}

	// Keep valid UTF-8 and replace each stray byte with U+FFFD.
	std::string utf8ReplaceInvalid(const std::string &input)
	{
		std::string out;
		out.reserve(input.size());
		for (size_t i = 0; i < input.size();)
		{
			const auto sequence = utf8SequenceAt(input, i);
			if (sequence.second)
			{
				out.append(input, i, sequence.first);
				i += sequence.first;
			}
			else
			{
				out.append("\xEF\xBF\xBD");
				++i;
			}
		}
		return out;
	}

	// GBK and the other CJK code pages accept most high-byte pairs, CP1252
	// almost any byte string: a strict acceptance alone is weak evidence. When
	// at least two multi-byte UTF-8 sequences cover half the buffer, treat it
	// as UTF-8 text with stray bytes and replace only those, instead of
	// re-encoding everything into mojibake.
	bool utf8EvidenceBeatsCandidate(const std::string &input)
	{
		const auto evidence = utf8MultibyteEvidence(input);
		return evidence.first >= 2 && evidence.second * 2 >= input.size();
	}
} // namespace

std::string Utility::fileBytesToUtf8(const std::string &input)
{
	if (input.empty())
		return input;

	// Check for UTF-8 BOM
	if (input.size() >= 3 &&
		static_cast<unsigned char>(input[0]) == 0xEF &&
		static_cast<unsigned char>(input[1]) == 0xBB &&
		static_cast<unsigned char>(input[2]) == 0xBF)
	{
		return input.substr(3);
	}

	// Check for UTF-16 BOM: convert complete 16-bit units (a trailing odd byte
	// is dropped); keep the original bytes when the payload is not decodable.
	if (input.size() >= 2)
	{
		const bool utf16Le = static_cast<unsigned char>(input[0]) == 0xFF && static_cast<unsigned char>(input[1]) == 0xFE;
		const bool utf16Be = static_cast<unsigned char>(input[0]) == 0xFE && static_cast<unsigned char>(input[1]) == 0xFF;
		if (utf16Le || utf16Be)
		{
			const size_t units = (input.size() - 2) / 2;
			std::string converted;
			size_t tailBytes = 0;
			if (iconvToUtf8(input.substr(2, units * 2), utf16Le ? "UTF-16LE" : "UTF-16BE", converted, tailBytes) == ICONV_ACCEPTED && !converted.empty())
			{
				return converted;
			}
			return input;
		}
	}

	// Valid UTF-8 (includes pure ASCII) passes through unchanged: the common case
	if (isValidUTF8(input))
	{
		return input;
	}

	// A trailing incomplete UTF-8 character (a chunk boundary cut a character)
	// must not be re-detected as GBK below: the prefix is already correct UTF-8
	// and the tail bytes continue in the next chunk.
	const size_t tail = utf8IncompleteTailBytes(input);
	if (tail > 0 && isValidUTF8(input.substr(0, input.size() - tail)))
	{
		return input;
	}

	// Try the shared encoding candidates in order of likelihood: the first
	// candidate that converts strictly wins. A trailing incomplete multi-byte
	// sequence (EINVAL) means the chunk split a character: convert the complete
	// prefix and pass the tail bytes through unchanged for the next chunk.
	for (const EncodingCandidate &candidate : ENCODING_CANDIDATES)
	{
		if (candidate.iconvName == nullptr)
		{
			continue; // CP_ACP has no portable POSIX equivalent
		}
		std::string converted;
		size_t tailBytes = 0;
		const IconvOutcome outcome = iconvToUtf8(input, candidate.iconvName, converted, tailBytes);
		if (outcome == ICONV_ACCEPTED)
		{
			if (utf8EvidenceBeatsCandidate(input))
			{
				return utf8ReplaceInvalid(input);
			}
			return converted;
		}
		if (outcome == ICONV_SPLIT_TAIL)
		{
			return converted + input.substr(input.size() - tailBytes);
		}
	}

	// No candidate matched: keep the original bytes, JSON serialization replaces
	// invalid UTF-8 with U+FFFD.
	return input;
}
void Utility::appendStrTimeAttr(nlohmann::json &jsonObj, const std::string &key)
{
	if (HAS_JSON_FIELD(jsonObj, key))
	{
		jsonObj[key + JSON_KEY_TIME_POSTTIX_STR] = std::string(DateTime::formatLocalTime(std::chrono::system_clock::from_time_t(GET_JSON_INT64_VALUE(jsonObj, key))));
	}
}


void Utility::appendStrDayTimeAttr(nlohmann::json &jsonObj, const std::string &key)
{
	if (HAS_JSON_FIELD(jsonObj, key))
	{
		jsonObj[key + JSON_KEY_TIME_POSTTIX_STR] = std::string(splitString(DateTime::formatISO8601Time(std::chrono::system_clock::from_time_t(GET_JSON_INT64_VALUE(jsonObj, key))), "T").back());
	}
}


bool Utility::containsSpecialCharacters(const std::string &str)
{
	for (const char &c : str)
	{
		// Check for common special characters and escape sequences
		if (c == '\n' || c == '\t' || c == '\\' || c == '\"' || c == '\b' || c == '\f' || c == '\r' || c == ',')
		{
			return true;
		}

		// Check for UTF-8 non-printable characters
		if ((unsigned char)c < 32 || (unsigned char)c == 127)
		{
			return true;
		}
	}
	return false;
}


std::string Utility::strToupper(std::string s)
{
	std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c)
				   { return std::toupper(c); });
	return s;
}


bool Utility::isValidUTF8(const std::string &str)
{
	const unsigned char *bytes = reinterpret_cast<const unsigned char *>(str.c_str());
	size_t len = str.length();

	for (size_t i = 0; i < len;)
	{
		if (bytes[i] < 0x80)
		{
			i++;
		}
		else if ((bytes[i] & 0xE0) == 0xC0)
		{
			if (i + 1 >= len || (bytes[i + 1] & 0xC0) != 0x80)
				return false;
			i += 2;
		}
		else if ((bytes[i] & 0xF0) == 0xE0)
		{
			if (i + 2 >= len || (bytes[i + 1] & 0xC0) != 0x80 || (bytes[i + 2] & 0xC0) != 0x80)
				return false;
			i += 3;
		}
		else if ((bytes[i] & 0xF8) == 0xF0)
		{
			if (i + 3 >= len || (bytes[i + 1] & 0xC0) != 0x80 || (bytes[i + 2] & 0xC0) != 0x80 || (bytes[i + 3] & 0xC0) != 0x80)
				return false;
			i += 4;
		}
		else
		{
			return false;
		}
	}
	return true;
}

size_t Utility::utf8IncompleteTailBytes(const std::string &str)
{
	const size_t len = str.size();

	// Count trailing continuation bytes (0x80-0xBF), at most three.
	size_t run = 0;
	while (run < 3 && run < len && (static_cast<unsigned char>(str[len - 1 - run]) & 0xC0) == 0x80)
	{
		++run;
	}
	if (run == len)
	{
		return 0; // only continuation bytes: the lead byte is not in this buffer
	}

	const unsigned char lead = static_cast<unsigned char>(str[len - 1 - run]);
	size_t expected = 0;
	if (lead >= 0xC2 && lead <= 0xDF)
	{
		expected = 1;
	}
	else if (lead >= 0xE0 && lead <= 0xEF)
	{
		expected = 2;
	}
	else if (lead >= 0xF0 && lead <= 0xF4)
	{
		expected = 3;
	}
	return (run < expected) ? run + 1 : 0;
}


