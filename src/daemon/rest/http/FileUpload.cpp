// src/daemon/rest/http/FileUpload.cpp
#include "FileUpload.h"

#include <cerrno>
#include <filesystem>
#include <system_error>

#if defined(_WIN32)
#include <io.h>
#else
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#endif

#include "../../../common/StreamLogger.h"
#include "../../../common/Utility.h"

FdFileStream::FdFileStream(int fd) : m_fd(fd) { m_good = fd >= 0; }

FdFileStream::~FdFileStream() { close(); }

void FdFileStream::attach(int fd)
{
	close();
	m_fd = fd;
	m_good = fd >= 0;
}

std::streamsize FdFileStream::read(char *buf, std::size_t size)
{
	std::streamsize total = 0;
	while (buf != nullptr && m_fd >= 0 && total < static_cast<std::streamsize>(size))
	{
		const auto n = ::read(m_fd, buf + total, size - static_cast<std::size_t>(total));
		if (n > 0)
		{
			total += n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			m_good = false;
		if (n == 0)
			m_eof = true;
		break;
	}
	m_gcount = total;
	return total;
}

void FdFileStream::write(const char *buf, std::size_t size)
{
	if (m_fd < 0 || buf == nullptr)
	{
		m_good = false;
		return;
	}
	while (size > 0)
	{
		const auto n = ::write(m_fd, buf, size);
		if (n > 0)
		{
			buf += n;
			size -= static_cast<std::size_t>(n);
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		m_good = false;
		break;
	}
}

void FdFileStream::close()
{
	if (m_fd >= 0)
	{
		::close(m_fd);
		m_fd = -1;
	}
}

bool FileUploadInfo::isPathLengthValid(const std::string &filePath)
{
#if defined(PATH_MAX)
	constexpr std::size_t maxPathLen = PATH_MAX;
#else
	constexpr std::size_t maxPathLen = 4096;
#endif
	constexpr std::size_t maxComponentLen = 255;
	if (filePath.size() >= maxPathLen)
		return false;
	std::size_t start = 0;
	while (start < filePath.size())
	{
		auto end = filePath.find('/', start);
#if defined(_WIN32)
		const auto bslash = filePath.find('\\', start);
		if (bslash != std::string::npos && (end == std::string::npos || bslash < end))
			end = bslash;
#endif
		if (end == std::string::npos)
			end = filePath.size();
		if (end - start > maxComponentLen)
			return false;
		start = end + 1;
	}
	return true;
}

std::string FileUploadInfo::makeTempPath(const std::string &uploadFilePath)
{
	return (std::filesystem::path(uploadFilePath).parent_path() / (".appmesh-upload-" + Utility::uuid() + ".part"))
		.string();
}

FileUploadInfo::FileUploadInfo(const std::string &uploadFilePath, const std::string &tempFilePath,
							   const HttpHeaderMap &requestHeaders, bool overwrite,
							   const std::string &allowedBaseDir)
	: m_filePath(uploadFilePath), m_tempPath(tempFilePath), m_requestHeaders(requestHeaders), m_overwrite(overwrite)
{
	// Missing parent directories are created for every transport surface; the
	// jailed component walk keeps creation inside the jail even on a symlink swap.
	const auto parentDir = std::filesystem::path(uploadFilePath).parent_path().string();
	// share/ is the cross-principal exchange area: keep its auto-created entries readable despite the umask.
	const auto shareRoot = (std::filesystem::path(allowedBaseDir) / APPMESH_WORK_SHARE_DIR).string();
	m_sharedArea = !allowedBaseDir.empty() && Utility::isPathTraversalSafe(shareRoot, uploadFilePath);
	if (!parentDir.empty() &&
		!Utility::createDirectoriesWithinJail(parentDir, allowedBaseDir, m_sharedArea ? 0755 : 0))
	{
		m_rejected = true;
		return;
	}
#if !defined(_WIN32)
	// An overwrite publishes a fresh inode: record the replaced file's attributes now,
	// before the temp exists (a later stat could see a concurrent writer's file).
	if (m_overwrite)
	{
		const int statDirFd = ::open(parentDir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (statDirFd >= 0)
		{
			struct stat st
			{
			};
			if (::fstatat(statDirFd, std::filesystem::path(uploadFilePath).filename().c_str(), &st,
						  AT_SYMLINK_NOFOLLOW) == 0 &&
				S_ISREG(st.st_mode))
			{
				m_preservedSt = st;
				m_hasPreserved = true;
			}
			::close(statDirFd);
		}
	}
#endif
	// Open through the jailed helper: the fd is pinned to a verified in-jail
	// inode, so a directory component swapped to a symlink cannot move the temp
	// file (or its later rename) out of the jail. m_dirFd keeps the pinned
	// parent directory so commit() publishes relative to it.
	std::string resolvedTemp;
	const int fd = Utility::openFileWithinJail(tempFilePath, true, allowedBaseDir, resolvedTemp, &m_rejected, &m_dirFd);
	if (fd >= 0)
	{
		if (!resolvedTemp.empty())
			m_tempPath = std::move(resolvedTemp); // cleanup and rename target the verified location
		m_file.attach(fd);
	}
}

FileUploadInfo::~FileUploadInfo()
{
	if (m_file.is_open())
		m_file.close();
	if (!m_committed && !m_tempPath.empty())
	{
#if defined(_WIN32)
		if (std::remove(m_tempPath.c_str()) != 0)
			LOG_WAR << "FileUploadInfo::~FileUploadInfo() remove failed for <" << m_tempPath << ">: " << last_error_msg();
#else
		if (m_dirFd >= 0)
		{
			const std::string tempLeaf = std::filesystem::path(m_tempPath).filename().string();
			if (::unlinkat(m_dirFd, tempLeaf.c_str(), 0) != 0)
				LOG_WAR << "FileUploadInfo::~FileUploadInfo() unlinkat failed for <" << m_tempPath << ">: " << last_error_msg();
		}
		else if (std::remove(m_tempPath.c_str()) != 0)
			LOG_WAR << "FileUploadInfo::~FileUploadInfo() remove failed for <" << m_tempPath << ">: " << last_error_msg();
#endif
	}
#if !defined(_WIN32)
	if (m_dirFd >= 0)
		::close(m_dirFd);
#endif
}

FileUploadInfo::CommitResult FileUploadInfo::commit()
{
	m_file.flush();
#if defined(_WIN32)
	m_file.close(); // Windows rename refuses an open file
	// Windows has no renameat/linkat/fstatat: the temp and destination names stay
	// lexical (same platform limitation as the fd reflection in the jail helper).
	std::error_code ec;
	if (m_overwrite)
	{
		// Windows rename refuses an existing destination, so clear it and retry
		// (no concurrent winner to lose).
		std::filesystem::rename(m_tempPath, m_filePath, ec);
		if (ec == std::errc::file_exists || ec == std::errc::permission_denied)
		{
			std::error_code removeEc;
			std::filesystem::remove(m_filePath, removeEc);
			std::filesystem::rename(m_tempPath, m_filePath, ec);
		}
		if (ec)
			return CommitResult::Failed;
		m_committed = true;
		return CommitResult::Committed;
	}
	std::filesystem::create_hard_link(m_tempPath, m_filePath, ec);
	if (ec == std::errc::file_exists)
		return CommitResult::AlreadyExists;
	if (ec)
	{
		// Filesystems without hard links (FAT, some CIFS/FUSE mounts): a checked rename keeps
		// uploads working there, at the cost of a tiny window where a concurrent winner is replaced.
		if (std::filesystem::exists(m_filePath, ec))
			return CommitResult::AlreadyExists;
		std::filesystem::rename(m_tempPath, m_filePath, ec);
		if (ec)
			return CommitResult::Failed;
	}
	else
	{
		std::filesystem::remove(m_tempPath, ec);
	}
	m_committed = true;
	return CommitResult::Committed;
#else
	if (m_dirFd < 0)
		return CommitResult::Failed;
	const std::string tempLeaf = std::filesystem::path(m_tempPath).filename().string();
	const std::string destLeaf = std::filesystem::path(m_filePath).filename().string();
	// Flush the data before the rename publishes it; a failed fsync only warns (fsync-less filesystems).
	if (m_file.is_open() && ::fsync(m_file.fd()) != 0)
		LOG_WAR << "FileUploadInfo::commit() fsync failed: " << last_error_msg();
	if (m_overwrite)
	{
		// renameat against the pinned parent keeps the final landing spot inside
		// the verified directory even if a parent component was swapped meanwhile.
		if (::renameat(m_dirFd, tempLeaf.c_str(), m_dirFd, destLeaf.c_str()) != 0)
			return CommitResult::Failed;
		m_committed = true;
		restorePreservedAttributes();
		applySharedDefaultMode();
		return CommitResult::Committed;
	}
	if (::linkat(m_dirFd, tempLeaf.c_str(), m_dirFd, destLeaf.c_str(), 0) == 0)
	{
		::unlinkat(m_dirFd, tempLeaf.c_str(), 0);
	}
	else if (errno == EEXIST)
	{
		return CommitResult::AlreadyExists;
	}
	else
	{
		// Filesystems without hard links (FAT, some CIFS/FUSE mounts): a checked rename keeps
		// uploads working there, at the cost of a tiny window where a concurrent winner is replaced.
		struct stat st
		{
		};
		if (::fstatat(m_dirFd, destLeaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
			return CommitResult::AlreadyExists;
		if (::renameat(m_dirFd, tempLeaf.c_str(), m_dirFd, destLeaf.c_str()) != 0)
			return CommitResult::Failed;
	}
	m_committed = true;
	applySharedDefaultMode();
	return CommitResult::Committed;
#endif
}

#if !defined(_WIN32)
void FileUploadInfo::restorePreservedAttributes()
{
	if (!m_hasPreserved || !m_file.is_open())
		return;
	const auto userIt = m_requestHeaders.find(HTTP_HEADER_KEY_file_user);
	const auto groupIt = m_requestHeaders.find(HTTP_HEADER_KEY_file_group);
	if ((userIt == m_requestHeaders.end() || userIt->second.empty()) &&
		(groupIt == m_requestHeaders.end() || groupIt->second.empty()))
	{
		if (::fchown(m_file.fd(), m_preservedSt.st_uid, m_preservedSt.st_gid) != 0)
			LOG_WAR << "FileUploadInfo::restorePreservedAttributes() fchown failed: " << last_error_msg();
	}
	::fchmod(m_file.fd(), m_preservedSt.st_mode & 07777);
}
#endif

void FileUploadInfo::applySharedDefaultMode()
{
#if !defined(_WIN32)
	if (m_sharedArea && !m_hasPreserved && m_file.is_open())
		::fchmod(m_file.fd(), 0644);
#endif
}
