#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdarg>
#include <cstdlib>
#include <errno.h>
#include <fstream>
#include <future>
#include <iterator>
#include <list>
#include <locale>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#if !defined(_WIN32)
#include <iconv.h>
#include <pthread.h>
#include <sys/file.h>
#endif
#include <thread>
#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

#include <boost/algorithm/string.hpp>
#include <json/json.h>
#include "os/chown.h"
#include "os/filesystem.h"
#include "os/linux.h"

#include "Utility.h"

const std::string Utility::getExecutablePath()
{
	const static char fname[] = "Utility::getExecutablePath() ";
#if defined(_WIN32)
	char buf[MAX_PATH] = {0};
	DWORD len = ::GetModuleFileNameA(NULL, buf, MAX_PATH);
	if (len == 0 || len >= MAX_PATH)
	{
		LOG_ERR << fname << "Failed to retrieve executable path: " << ::GetLastError();
		return "";
	}

	return fs::path(buf).string();

#elif defined(__linux__)
	char buf[PATH_MAX] = {0};
	auto count = ::readlink("/proc/self/exe", buf, PATH_MAX);
	if (count < 0 || count >= PATH_MAX)
	{
		LOG_ERR << fname << "Failed to read /proc/self/exe: " << last_error_msg();
		return "";
	}
	buf[count] = '\0';
	return buf;

#elif defined(__APPLE__)
	std::vector<char> buf(PATH_MAX);
	uint32_t size = buf.size();
	if (_NSGetExecutablePath(buf.data(), &size) != 0)
	{
		LOG_ERR << fname << "Failed to retrieve executable path";
		return "";
	}

	char realPath[PATH_MAX] = {0};
	if (realpath(buf.data(), realPath) == nullptr)
	{
		LOG_ERR << fname << "Failed to resolve real path: " << last_error_msg();
		return "";
	}
	return realPath;

#else
	LOG_ERR << fname << "Platform not supported";
	return "";
#endif
}

const std::string &Utility::getBinDir()
{
	static const std::string selfBinDir = fs::path(getExecutablePath()).parent_path().string();
	return selfBinDir;
}

namespace
{
	struct PathState
	{
		std::mutex mutex;
		std::string homeDir;
		std::string workDir;
		bool initialized = false;
	};

	// Immortal singleton: avoids static destruction order crashes when global test/process destructors call initPaths().
	PathState &pathState()
	{
		static auto *state = new PathState();
		return *state;
	}

	std::string normalizePath(const fs::path &p)
	{
		if (p.empty())
			return "";
		std::error_code ec;
		fs::path normalized = fs::weakly_canonical(p, ec);
		if (ec)
		{
			ec.clear();
			normalized = fs::absolute(p, ec);
			if (ec)
				normalized = p;
			normalized = normalized.lexically_normal();
		}
		std::string result = normalized.string();
		const size_t minLen = std::max<size_t>(1, normalized.root_path().string().size());
		while (result.size() > minLen && (result.back() == '/' || result.back() == '\\'))
			result.pop_back();
		return result;
	}

	void initPathsLocked(PathState &state, const std::string &homeOverride, const std::string &workDirOverride,
						 const std::string &configPeekPath = "")
	{
		const fs::path exeHome = fs::path(Utility::getBinDir()).parent_path();
		fs::path homePath;
		if (!homeOverride.empty())
		{
			homePath = homeOverride;
		}
		else
		{
			std::error_code ec;
			const fs::path canonicalExeHome = fs::canonical(exeHome, ec);
			if (!ec && (Utility::isDirExist((canonicalExeHome / APPMESH_WORK_CONFIG_DIR).string()) ||
						Utility::isDirExist((canonicalExeHome / "script").string())))
			{
				homePath = canonicalExeHome;
			}
			else if (const auto envHome = Utility::getenvTrimmed("APPMESH_HOME"); !envHome.empty())
			{
				homePath = envHome;
			}
			else
			{
				homePath = exeHome;
			}
		}
		state.homeDir = normalizePath(homePath);

		std::string workCandidate;
		if (!workDirOverride.empty())
		{
			workCandidate = workDirOverride;
		}
		else if (const auto envWork = Utility::getenvTrimmed("APPMESH_WORK_DIR"); !envWork.empty())
		{
			workCandidate = envWork;
		}
		else if (const auto envLegacyWork = Utility::getenvTrimmed("APPMESH_BaseConfig_WorkingDirectory");
				 !envLegacyWork.empty())
		{
			workCandidate = envLegacyWork;
		}
		else
		{
			// Peek config.yaml before Configuration loads so log/PID/config paths agree on the work tree.
			const fs::path explicitCfg = configPeekPath;
			const fs::path workCfg =
				fs::path(state.homeDir) / APPMESH_WORK_DIR / APPMESH_WORK_CONFIG_DIR / APPMESH_CONFIG_YAML_FILE;
			const fs::path homeCfg = fs::path(state.homeDir) / APPMESH_WORK_CONFIG_DIR / APPMESH_CONFIG_YAML_FILE;
			fs::path cfgPath;
			if (!explicitCfg.empty() && Utility::isFileExist(explicitCfg.string()))
				cfgPath = explicitCfg;
			else if (Utility::isFileExist(workCfg.string()))
				cfgPath = workCfg;
			else if (Utility::isFileExist(homeCfg.string()))
				cfgPath = homeCfg;
			if (!cfgPath.empty())
			{
				try
				{
					const YAML::Node root = YAML::LoadFile(cfgPath.string());
					if (root.IsMap())
					{
						const YAML::Node base = root[JSON_KEY_BaseConfig];
						if (base && base.IsMap())
						{
							const YAML::Node wd = base[JSON_KEY_WorkingDirectory];
							if (wd && wd.IsScalar() && !wd.IsNull())
							{
								const auto val = Utility::stdStringTrim(wd.as<std::string>());
								if (!val.empty())
									workCandidate = val;
							}
						}
					}
				}
				catch (...)
				{
				}
			}
		}

		fs::path workPath = workCandidate.empty() ? (fs::path(state.homeDir) / APPMESH_WORK_DIR) : fs::path(workCandidate);
		if (workPath.is_relative())
			workPath = (fs::path(state.homeDir) / workPath).lexically_normal();
		state.workDir = normalizePath(workPath);
		state.initialized = true;
	}
}

void Utility::initPaths(const std::string &homeOverride, const std::string &workDirOverride,
						const std::string &configPeekPath)
{
	auto &state = pathState();
	std::lock_guard guard(state.mutex);
	initPathsLocked(state, homeOverride, workDirOverride, configPeekPath);
}

const std::string &Utility::getHomeDir()
{
	auto &state = pathState();
	std::lock_guard guard(state.mutex);
	if (!state.initialized)
		initPathsLocked(state, "", "");
	return state.homeDir;
}

const std::string &Utility::getWorkDir()
{
	auto &state = pathState();
	std::lock_guard guard(state.mutex);
	if (!state.initialized)
		initPathsLocked(state, "", "");
	return state.workDir;
}

const std::string Utility::getPidFilePath()
{
	return (fs::path(getWorkDir()) / APPMESH_RUNTIME_DIR / PID_FILE).string();
}

std::string Utility::resolveReadablePath(const std::string &filePath)
{
	if (filePath.empty())
		return "";
	const fs::path p(filePath);
	if (p.is_absolute())
		return p.lexically_normal().string();
	const auto workCandidate = (fs::path(getWorkDir()) / p).lexically_normal().string();
	if (isFileExist(workCandidate) || isDirExist(workCandidate))
		return workCandidate;
	const auto homeCandidate = (fs::path(getHomeDir()) / p).lexically_normal().string();
	if (isFileExist(homeCandidate) || isDirExist(homeCandidate))
		return homeCandidate;
	return workCandidate;
}

std::string Utility::expandPathTokens(const std::string &input)
{
	constexpr std::string_view homeToken = "${APPMESH_HOME}";
	constexpr std::string_view workToken = "${APPMESH_WORK_DIR}";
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
		if (input.compare(next, homeToken.size(), homeToken.data(), homeToken.size()) == 0)
		{
			result.append(getHomeDir());
			pos = next + homeToken.size();
		}
		else if (input.compare(next, workToken.size(), workToken.data(), workToken.size()) == 0)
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
	return (fs::path(getWorkDir()) / APPMESH_WORK_CONFIG_DIR / configFile).string();
}

const std::string Utility::getConfigFilePath(const std::string &configFile, bool write)
{
	const std::string workingConfigFile = getWorkConfigFilePath(configFile);
	if (write || Utility::isFileExist(workingConfigFile))
	{
		createDirectory((fs::path(getWorkDir()) / APPMESH_WORK_CONFIG_DIR).string(), fs::perms::owner_all);
		return workingConfigFile;
	}
	return (fs::path(getHomeDir()) / APPMESH_WORK_CONFIG_DIR / configFile).string();
}

bool Utility::isDirExist(const std::string &path)
{
	std::error_code ec;
	return fs::exists(path, ec) && fs::is_directory(path, ec);
}

bool Utility::isFileExist(const std::string &path)
{
	std::error_code ec;
	return fs::exists(path, ec) && !fs::is_directory(path, ec);
}

bool Utility::createDirectory(const std::string &path, fs::perms perms)
{
	const static char fname[] = "Utility::createDirectory() ";

	if (!isDirExist(path))
	{
		const fs::path directoryPath = fs::path(path);
		std::error_code ec;
		// A concurrent creator may win the race; an existing directory is success.
		const bool created = fs::create_directories(directoryPath, ec);
		if (ec)
		{
			LOG_ERR << fname << "Failed to create directory <" << path << "> with error: " << ec.message();
			return false;
		}
		if (created)
		{
			LOG_DBG << fname << "Created directory <" << path << ">";
			fs::permissions(directoryPath, perms);
		}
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

		if (fs::create_directories(path))
		{
			std::error_code ec;
			fs::permissions(path, perms, ec);
			return true;
		}
	}
	catch (const std::exception &e)
	{
		// create_directories throws on permission errors; catching here keeps a read-only container fatal-free.
		LOG_WAR << fname << "Cannot create directory <" << path << ">. Container might be read-only. Error: " << e.what();
	}
	return false;
}

bool Utility::removeDir(const std::string &path)
{
	const static char fname[] = "Utility::removeDir() ";

	std::error_code ec;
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
		std::error_code ec;
		fs::remove(path, ec);
		if (ec)
			LOG_WAR << fname << "Failed to remove file <" << path << "> with error: " << ec.message();
		else
			LOG_DBG << fname << "file <" << path << "> removed";
	}
}

void Utility::writeFileAtomic(const std::string &path, const std::string &content, uint16_t mode, const std::string &what)
{
	const auto tmp = os::createTmpFile(path, content, mode);
	if (tmp.empty())
		throw std::runtime_error("could not create temporary " + what);
	std::error_code renameError;
	fs::rename(tmp, path, renameError);
	if (renameError)
	{
		removeFile(tmp);
		throw std::runtime_error("failed to replace " + what + ": " + renameError.message());
	}
}

std::map<std::string, std::string> Utility::fileAttributeHeaders(const std::string &file)
{
	std::map<std::string, std::string> headers;
	if (const auto stat = os::fileStat(file))
	{
		const auto &[fileMode, fileUser, fileGroup] = *stat;
		headers[HTTP_HEADER_KEY_file_mode] = std::to_string(fileMode);
		headers[HTTP_HEADER_KEY_file_user] = fileUser;
		headers[HTTP_HEADER_KEY_file_group] = fileGroup;
	}
	return headers;
}

std::optional<int> Utility::parseFilePermission(const std::string &mode)
{
	if (mode.empty() || mode.size() > 10)
		return std::nullopt;
	unsigned int value = 0;
	const auto parsed = std::from_chars(mode.data(), mode.data() + mode.size(), value);
	if (parsed.ec != std::errc{} || parsed.ptr != mode.data() + mode.size() || value > 0777)
		return std::nullopt;
	return static_cast<int>(value);
}

void Utility::applyFilePermission(const std::string &file, HttpHeaderMap headers, int fd)
{
	const static char fname[] = "Utility::applyFilePermission() ";

	if (fd < 0 && !Utility::isFileExist(file))
	{
		return;
	}

#if !defined(_WIN32)
	auto userIt = headers.find(HTTP_HEADER_KEY_file_user);
	auto groupIt = headers.find(HTTP_HEADER_KEY_file_group);
	if (userIt != headers.end() && groupIt != headers.end() && !userIt->second.empty() && !groupIt->second.empty())
	{
		if (Utility::runningInContainer())
		{
			// Container uploads are created by the fixed daemon identity; never transfer to a host/client identity that may be absent.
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
#endif

	if (auto modeIt = headers.find(HTTP_HEADER_KEY_file_mode); modeIt != headers.end() && !modeIt->second.empty())
	{
		const auto parsedMode = Utility::parseFilePermission(modeIt->second);
		if (!parsedMode)
		{
			LOG_WAR << fname << "Invalid file mode value: " << modeIt->second;
			return;
		}
		int mode = *parsedMode;
		if (Utility::runningInContainer())
			mode |= 0400;
#if !defined(_WIN32)
		if (fd >= 0)
			os::fileChmodFd(fd, static_cast<uint16_t>(mode));
		else
#endif
			os::fileChmod(file, static_cast<uint16_t>(mode));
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
	std::array<char, BUFSIZ> buffer;
	std::string result;

	while (true)
	{
		std::size_t read = ::fread(buffer.data(), 1, BUFSIZ, file);

		if (::ferror(file))
		{
			// ferror() does not modify errno for a valid open stream, so errno still names the read failure.
			LOG_ERR << fname << "Failed to read file <" << path << "> with error: " << last_error_msg();
			::fclose(file);
			return "";
		}

		result.append(buffer.data(), read);

		if (read != BUFSIZ)
		{
			assert(feof(file));
			break;
		}
	};

	::fclose(file);
	return result;
}

std::string Utility::readFileCpp(const std::string &path)
{
	const static char fname[] = "Utility::readFileCpp() ";

	std::ifstream file(path.c_str(), std::ios::in | std::ios::binary);
	if (!file)
	{
		LOG_WAR << fname << "Cannot open file <" << path << ">";
		return std::string();
	}

	std::string content;

	file.seekg(0, std::ios::end);
	const std::streamoff size = file.tellg();
	if (size > 0)
		content.reserve(static_cast<size_t>(size));
	file.seekg(0, std::ios::beg);

	content.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());

	return content;
}

std::string Utility::readFileCpp(const std::string &path, long *position, long maxSize, bool readLine)
{
	const static char fname[] = "Utility::readFileCpp() ";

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

	fileStream.seekg(0, std::ios::end);
	const std::streampos fileSize = fileStream.tellg();
	if (fileSize == std::streampos(-1))
	{
		LOG_ERR << fname << "Failed to get size of file <" << path << ">";
		return std::string();
	}

	if (position && *position > fileSize)
	{
		throw std::invalid_argument(
			Utility::stringFormat("Invalid position <%ld>, file size: <%ld>", *position, static_cast<long>(fileSize)));
	}

	fileStream.clear();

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
		size_t readSize = (maxSize == 0) ? static_cast<size_t>(fileSize)
										 : std::min(static_cast<size_t>(maxSize), static_cast<size_t>(fileSize));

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
			result.resize(fileStream.gcount());
			// A full page can split a multibyte UTF-8 sequence; leave the tail bytes for the next
			// page so sanitization never discards them.
			if (maxSize > 0 && position && result.size() == static_cast<size_t>(maxSize))
				if (const size_t tail = Utility::utf8IncompleteTailBytes(result); tail > 0)
				{
					result.resize(result.size() - tail);
					fileStream.seekg(-static_cast<std::streamoff>(tail), std::ios::cur);
				}
		}
	}
	else
	{
		size_t readSize = std::min(static_cast<size_t>(-maxSize), static_cast<size_t>(fileSize));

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

	if (position)
	{
		const std::streampos currentPos = fileStream.tellg();
		if (currentPos == std::streampos(-1))
		{
			*position = *position + static_cast<long>(result.size());
		}
		else
		{
			*position = static_cast<long>(currentPos);
		}
	}

	return fileBytesToUtf8(result);
}

std::string Utility::readFilePage(const std::string &path, long *position, long maxSize)
{
	// The pump keeps the in-run rotation prefix in path+".bak"; pages address bak then path as one stream.
	const auto bakPath = path + STDOUT_BAK_POSTFIX;
	std::error_code ec;
	auto bakSize = static_cast<long>(fs::is_regular_file(bakPath, ec) ? fs::file_size(bakPath, ec) : 0);
	if (ec)
		bakSize = 0;
	ec.clear();
	auto pathSize = static_cast<long>(fs::is_regular_file(path, ec) ? fs::file_size(path, ec) : 0);
	if (ec)
		pathSize = 0;

	const long total = bakSize + pathSize;
	const long requested = position ? *position : 0;
	long pos = requested > 0 ? requested : 0;
	if (pos > total)
	{
		throw std::invalid_argument(
			Utility::stringFormat("Invalid position <%ld>, file size: <%ld>", requested, total));
	}

	std::string page;
	if (pos < bakSize)
	{
		// Quota stays the caller's so the overload's EOF clamp keeps its UTF-8 tail fallback away
		// from the segment boundary; a boundary page may end short and continue on the next call.
		long bakPos = pos;
		page = readFileCpp(bakPath, &bakPos, maxSize);
		if (position)
			*position = bakPos;
		// A trimmed tail left bakPos short of the boundary: return the short page and re-read the
		// tail next call, so the continuation never skips bytes.
		if (bakPos >= bakSize && (maxSize == 0 || static_cast<long>(page.size()) < maxSize))
		{
			const long remaining = maxSize == 0 ? 0 : maxSize - static_cast<long>(page.size());
			long headPos = 0;
			page += readFileCpp(path, &headPos, remaining);
			if (position)
				*position = bakSize + headPos;
		}
	}
	else
	{
		long headPos = pos - bakSize;
		page = readFileCpp(path, &headPos, maxSize);
		if (position)
			*position = headPos + bakSize;
	}
	return page;
}

namespace
{
	// Case folds on macOS/Windows so a differently-cased alias of the install tree or /proc cannot slip past; byte-exact elsewhere.
	bool pathPrefixMatch(const std::string &path, const std::string &prefixWithSlash, const std::string &prefixExact)
	{
		const auto equalWithin = [&path](size_t length, const std::string &prefix)
		{
#if defined(__APPLE__) || defined(_WIN32)
			return boost::iequals(std::string_view(path.data(), length), std::string_view(prefix.data(), length));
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
#elif !defined(_WIN32)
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

#if !defined(_WIN32)
	// Walk a canonical absolute path from the root, pinning every level with O_NOFOLLOW: a swapped
	// intermediate symlink either fails the walk or cannot redirect the already-pinned result.
	int pinDirectoryChain(const fs::path &absolutePath)
	{
		if (!absolutePath.is_absolute())
			return -1;
		int dirFd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dirFd < 0)
			return -1;
		for (const auto &component : absolutePath)
		{
			if (component == "/" || component.empty())
				continue;
			const int next = ::openat(dirFd, component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			::close(dirFd);
			if (next < 0)
				return -1;
			dirFd = next;
		}
		return dirFd;
	}
#endif
}

bool Utility::isPathTraversalSafe(const std::string &baseDir, const std::string &filePath)
{
	std::error_code ec;

	fs::path canonicalBase = fs::canonical(fs::path(baseDir), ec);
	if (ec)
	{
		return false;
	}

	fs::path file(filePath);

	fs::path resolvedPath = fs::canonical(file, ec);
	if (ec)
	{
		// File does not exist yet (e.g. upload target): canonicalize the nearest existing ancestor and
		// re-append the missing tail, so uploads into new subdirectories of the base stay allowed.
		fs::path remaining;
		fs::path ancestor = std::move(file);
		while (!ancestor.empty())
		{
			fs::path parent = ancestor.parent_path();
			if (parent == ancestor)
				break;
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
			return false;
		}
	}

	std::string baseStr = canonicalBase.string();
	if (baseStr.back() != fs::path::preferred_separator)
	{
		baseStr += fs::path::preferred_separator;
	}
	std::string resolvedStr = resolvedPath.string();

	if (!pathPrefixMatch(resolvedStr, baseStr, canonicalBase.string()))
	{
		return false;
	}

	return true;
}

std::string Utility::principalWorkspaceDir(const std::string &principalId)
{
	// Single source of the on-disk workspace naming; empty principal denies the tree.
	if (principalId.empty())
		return {};
	return (fs::path(getWorkDir()) / APPMESH_WORKSPACES_DIR / sha256Hex(principalId).substr(0, 16)).string();
}

bool Utility::validateFilePath(const std::string &filePath, const std::string &allowedBaseDir,
							   const std::string &principalWorkspaceDir)
{
	if (filePath.find('\0') != std::string::npos)
		return false;
#if defined(PATH_MAX)
	constexpr std::size_t maxPathLen = PATH_MAX;
#else
	constexpr std::size_t maxPathLen = 4096;
#endif
	if (filePath.size() >= maxPathLen)
		return false;
	// Component-level ".." check avoids false positives on names like "..hidden".
	for (const auto &component : fs::path(filePath))
	{
		if (component == ".." || component.string().size() > 255)
			return false;
	}
	// Reject procfs/sysfs/devfs: their files stat as regular size-0, so a download would answer 200 empty.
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
	if (!allowedBaseDir.empty() && !isPathTraversalSafe(allowedBaseDir, filePath))
		return false;
	const auto workDir = Utility::getWorkDir();
	// workspaces/ opens only the caller's principal dir, lexically: the hash dir may not exist yet,
	// and the open/unlink fd re-verification below re-runs this rule on the canonical path anyway.
	std::string ownWorkspace = fs::path(principalWorkspaceDir).string();
	std::string ownWorkspaceSlash;
	if (!ownWorkspace.empty() && ownWorkspace.back() != fs::path::preferred_separator)
		ownWorkspaceSlash = std::string(1, fs::path::preferred_separator);
	const auto workspacesRoot = (fs::path(workDir) / APPMESH_WORKSPACES_DIR).string();
	// The bare workspaces root stays passable so the first upload can create the caller's hash dir
	// inside it; the root itself carries no payload (directories never download, upload or delete).
	std::string filePathNormalized = fs::path(filePath).string();
	while (!filePathNormalized.empty() && filePathNormalized.back() == fs::path::preferred_separator)
		filePathNormalized.pop_back();
	const auto inOwnWorkspace =
		!ownWorkspace.empty() &&
		(pathPrefixMatch(filePathNormalized, ownWorkspace + ownWorkspaceSlash, ownWorkspace) ||
		 filePathNormalized == workspacesRoot);
	const auto inWorkExchange =
		isPathTraversalSafe((fs::path(workDir) / APPMESH_WORK_SHARE_DIR).string(), filePath) || inOwnWorkspace;
	if (isPathTraversalSafe(workDir, filePath) && !inWorkExchange)
		return false;
	if (isPathTraversalSafe(getHomeDir(), filePath) && !inWorkExchange)
		return false;
	// The pseudo-fs check above is lexical; re-check the canonicalized path so a planted symlink cannot reach /proc.
	std::error_code resolveEc;
	const auto resolvedPath = fs::canonical(filePath, resolveEc);
	if (!resolveEc && isPseudoFsPath(resolvedPath.string()))
		return false;
	return true;
}

std::string Utility::filePathNotAllowedMessage(const std::string &allowedBaseDir, const std::string &principalWorkspaceDir)
{
	// Naming the bare work dir sent clients retrying paths that keep refusing; the default jail only
	// exchanges share/ and the caller's own workspaces/ directory.
	if (allowedBaseDir == getWorkDir())
	{
		const auto workDir = fs::path(getWorkDir());
		return "File path is not allowed; only <" + (workDir / APPMESH_WORK_SHARE_DIR).string() +
			   "> and the caller's own workspace <" + principalWorkspaceDir + "> are exchangeable under the default file jail";
	}
	return "File path is not allowed; the allowed base directory is <" + allowedBaseDir + ">";
}

int Utility::openFileWithinJail(const std::string &filePath, bool forWrite, const std::string &allowedBaseDir,
								const std::string &principalWorkspaceDir, std::string &resolvedOut, bool *rejectedOut,
								int *dirFdOut)
{
	const static char fname[] = "Utility::openFileWithinJail() ";
	resolvedOut.clear();
	if (rejectedOut)
		*rejectedOut = false;
	if (dirFdOut)
		*dirFdOut = -1;
	// Cheap lexical precheck keeps the caller's validate-then-403 log semantics.
	if (!validateFilePath(filePath, allowedBaseDir, principalWorkspaceDir))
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
	std::string exclusiveName;
	if (forWrite)
	{
		// The O_EXCL temp name is created through a pinned dirfd, so a rejected jail check can drop exactly the file just created.
		const fs::path temp(filePath);
		exclusiveName = temp.filename().string();
		if (exclusiveName.empty() || exclusiveName == "." || exclusiveName == "..")
			return -1;
		// Vet the canonical parent, then pin it by walking every level O_NOFOLLOW through pinned fds:
		// a swapped intermediate symlink either fails the walk or cannot redirect the pinned dirfd.
		std::error_code resolveEc;
		fs::path vetPath = fs::canonical(temp.parent_path(), resolveEc);
		const std::string vetPathStr = vetPath.string();
		if (resolveEc || !validateFilePath(vetPathStr, allowedBaseDir, principalWorkspaceDir))
		{
			if (rejectedOut)
				*rejectedOut = true;
			return -1;
		}
		// A walk failure (ELOOP/ENOTDIR/ENOENT) means a component moved against canonical(); keep
		// the 403 contract instead of reopening through an unverifiable path.
		dirFd = pinDirectoryChain(vetPath);
		if (dirFd < 0)
		{
			if (rejectedOut)
				*rejectedOut = true;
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
		// canonical() resolves every symlink, so pinning its parent chain O_NOFOLLOW and opening the
		// leaf through it proves the fd cannot be redirected outside the jail by any mid-open swap.
		std::error_code resolveEc;
		const fs::path vetPath = fs::canonical(fs::path(filePath), resolveEc);
		if (resolveEc)
		{
			LOG_ERR << fname << "Failed to open <" << filePath << "> for reading: " << last_error_msg();
			return -1;
		}
		if (!validateFilePath(vetPath.string(), allowedBaseDir, principalWorkspaceDir))
		{
			LOG_ERR << fname << "Resolved location of <" << filePath << "> is outside the allowed jail; rejecting the transfer";
			if (rejectedOut)
				*rejectedOut = true;
			return -1;
		}
		const int parentFd = pinDirectoryChain(vetPath.parent_path());
		if (parentFd < 0)
		{
			LOG_ERR << fname << "Failed to open <" << filePath << "> for reading: " << last_error_msg();
			return -1;
		}
		const std::string leaf = vetPath.filename().string();
		fd = ::openat(parentFd, leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		::close(parentFd);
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

	// Bind-mount/virtiofs nodes reflect a host-side path that never matches the jail prefix, so the
	// reflected location is informational only (log + resolvedOut); acceptance is decided by the pinned fd.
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
	// Both paths already carry a jail-proven fd (pinned parent-chain walk for reads, vetted-dirfd
	// create for writes); this final fstat only re-checks the fd itself stayed valid.
	struct stat openedSt
	{
	};
	if (::fstat(fd, &openedSt) != 0)
	{
		LOG_ERR << fname << "Resolved location <" << resolved << "> of <" << filePath
				<< "> does not carry the jail-validated inode; rejecting the transfer";
		if (rejectedOut)
			*rejectedOut = true;
		// ENOENT just means a racing writer already dropped the rejected temp.
		if (forWrite && !exclusiveName.empty() && ::unlinkat(dirFd, exclusiveName.c_str(), 0) != 0 && errno != ENOENT)
			LOG_ERR << fname << "Failed to unlink rejected temp file <" << exclusiveName << ">: " << last_error_msg();
		::close(fd);
		if (dirFd >= 0)
			::close(dirFd);
		return -1;
	}
	resolvedOut = std::move(resolved);
	if (dirFd >= 0)
	{
		if (dirFdOut != nullptr)
			*dirFdOut = dirFd;
		else
			::close(dirFd);
	}
	return fd;
#endif
}

Utility::JailUnlinkStatus Utility::unlinkFileWithinJail(const std::string &filePath, const std::string &allowedBaseDir,
														const std::string &principalWorkspaceDir, std::string &resolvedOut)
{
	const static char fname[] = "Utility::unlinkFileWithinJail() ";
	resolvedOut.clear();
	if (!validateFilePath(filePath, allowedBaseDir, principalWorkspaceDir))
		return JailUnlinkStatus::Rejected;

#if defined(_WIN32)
	// Windows offers no fd-to-path reflection, so the lexical check above is the
	// whole gate there (same platform limitation openFileWithinJail documents).
	struct _stat st
	{
	};
	if (::_stat(filePath.c_str(), &st) != 0)
		return JailUnlinkStatus::NotFound;
	if ((st.st_mode & _S_IFMT) != _S_IFREG)
		return JailUnlinkStatus::NotFound;
	if (::_unlink(filePath.c_str()) != 0)
	{
		LOG_ERR << fname << "Failed to unlink <" << filePath << ">: " << last_error_msg();
		return JailUnlinkStatus::Failed;
	}
	resolvedOut = filePath;
	return JailUnlinkStatus::Removed;
#else
	const fs::path target(filePath);
	const auto leaf = target.filename().string();
	if (!target.is_absolute() || leaf.empty() || leaf == "." || leaf == "..")
		return JailUnlinkStatus::Failed;

	// The parent walk may traverse legitimate symlinks; the final pinned directory is reflected and re-validated below.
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
	const auto closeGuard = [&dirFd]()
	{ ::close(dirFd); };

	const auto resolvedDir = reflectDirFdPath(dirFd);
	if (resolvedDir.empty())
	{
		closeGuard();
		return JailUnlinkStatus::Failed;
	}
	const auto resolvedLeafPath = (fs::path(resolvedDir) / leaf).string();
	if (!validateFilePath(resolvedLeafPath, allowedBaseDir, principalWorkspaceDir))
	{
		LOG_ERR << fname << "Resolved location <" << resolvedLeafPath << "> of <" << filePath
				<< "> is outside the allowed jail; rejecting the delete";
		closeGuard();
		return JailUnlinkStatus::Rejected;
	}
	struct stat st
	{
	};
	if (::fstatat(dirFd, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0)
	{
		closeGuard();
		return JailUnlinkStatus::NotFound;
	}
	if (!S_ISREG(st.st_mode))
	{
		// Directories and symlinks are not deletable payloads; the pin only removes the swap race.
		closeGuard();
		return JailUnlinkStatus::NotFound;
	}
	if (::unlinkat(dirFd, leaf.c_str(), 0) != 0)
	{
		LOG_ERR << fname << "Failed to unlink <" << resolvedLeafPath << ">: " << last_error_msg();
		closeGuard();
		return JailUnlinkStatus::Failed;
	}
	closeGuard();
	resolvedOut = resolvedLeafPath;
	return JailUnlinkStatus::Removed;
#endif
}

bool Utility::createDirectoriesWithinJail(const std::string &dirPath, const std::string &allowedBaseDir,
										  const std::string &principalWorkspaceDir, uint16_t explicitDirMode)
{
	const static char fname[] = "Utility::createDirectoriesWithinJail() ";
	// The not-yet-existing tail is covered by the ancestor walk inside validateFilePath.
	if (!validateFilePath(dirPath, allowedBaseDir, principalWorkspaceDir))
		return false;

#if defined(_WIN32)
	// No fd machinery to pin with on Windows; the lexical check above is the gate.
	std::error_code ec;
	return fs::create_directories(dirPath, ec) || (!ec && isDirExist(dirPath));
#else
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
		// Like unlinkFileWithinJail, the walk may traverse legitimate prefix symlinks (e.g. /tmp on macOS);
		// each mkdir re-validates its pinned parent and the final directory is re-checked, so swaps fail closed.
		auto next = ::openat(dirFd, component.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (next < 0 && errno == ENOENT)
		{
			// mkdir only inside a directory that just passed the jail check on its pinned fd.
			const auto pinned = reflectDirFdPath(dirFd);
			if (pinned.empty() || !validateFilePath(pinned, allowedBaseDir, principalWorkspaceDir))
			{
				LOG_ERR << fname << "Resolved parent <" << pinned << "> of <" << dirPath
						<< "> is outside the allowed jail; refusing to create directories";
				::close(dirFd);
				return false;
			}
			// EEXIST means a concurrent creator won the race; the re-open below still verifies the winner made a directory.
			if (::mkdirat(dirFd, component.c_str(), explicitDirMode ? explicitDirMode : 0755) != 0 && errno != EEXIST)
			{
				LOG_ERR << fname << "Failed to create <" << component << "> inside the jail: " << last_error_msg();
				::close(dirFd);
				return false;
			}
			// O_NOFOLLOW on the reopen: a swap that replaced the just-made dir with a symlink fails here.
			next = ::openat(dirFd, component.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			// mkdirat's mode is umask-masked (077 in the container); fchmod on the pinned fd restores the share default.
			if (explicitDirMode != 0 && next >= 0)
				::fchmod(next, explicitDirMode);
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
	return validateFilePath(resolvedDir, allowedBaseDir, principalWorkspaceDir);
#endif
}
