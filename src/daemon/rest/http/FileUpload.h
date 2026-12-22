// src/daemon/rest/http/FileUpload.h
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "../../../common/HttpHeaderMap.h"

class Response;

// Minimal fd-backed stream with the ifstream/ofstream subset the transfer paths
// use. The descriptor was jailed by Utility::openFileWithinJail at open time and
// pins the inode: reads and writes can never drift onto a path component that an
// attacker swapped to a symlink after validation.
class FdFileStream
{
public:
	FdFileStream() = default;
	explicit FdFileStream(int fd);
	~FdFileStream();
	FdFileStream(const FdFileStream &) = delete;
	FdFileStream &operator=(const FdFileStream &) = delete;

	void attach(int fd);
	bool is_open() const { return m_fd >= 0; }
	bool good() const { return m_good; }
	// True once a read hit end-of-file; a zero gcount with eof() set is a clean
	// stream end, not a failure.
	bool eof() const { return m_eof; }
	int fd() const { return m_fd; }

	// ifstream-style chunk read: loops over partial reads, only a zero gcount
	// (or a negative one on error) ends the transfer.
	std::streamsize read(char *buf, std::size_t size);
	std::streamsize gcount() const { return m_gcount; }

	// ofstream-style write of the full buffer; good() turns false on a short write.
	void write(const char *buf, std::size_t size);
	void flush() {} // unbuffered: every write already reached the kernel
	void close();

private:
	int m_fd = -1;
	bool m_good = false;
	bool m_eof = false;
	std::streamsize m_gcount = 0;
};

struct FileUploadInfo
{
	enum class CommitResult
	{
		Committed,
		AlreadyExists, // a concurrent upload won the destination
		Failed
	};

	static bool isPathLengthValid(const std::string &filePath);
	static std::string makeTempPath(const std::string &uploadFilePath);

	// Stream bytes into a temp file in the SAME directory as the destination, then
	// publish it in one step. The destination only ever appears as a complete file.
	// overwrite=true publishes by rename, atomically replacing an existing file.
	// allowedBaseDir is passed in (instead of reading Configuration) so this
	// transport header stays decoupled from daemon configuration internals.
	FileUploadInfo(const std::string &uploadFilePath, const std::string &tempFilePath,
				   const HttpHeaderMap &requestHeaders, bool overwrite = false,
				   const std::string &allowedBaseDir = "");

	// Unless the upload committed (was published), drop the partial temp file:
	// the destination never holds a partial file and a retry is never blocked.
	~FileUploadInfo();

	// The committed file's descriptor; stays open across commit on POSIX so the
	// post-commit chmod can ride the inode instead of the swappable name.
	int fd() const { return m_file.fd(); }

	// Publish the temp file without replacing an existing destination: rename() would
	// silently overwrite a concurrent winner of the precheck, link() cannot.
	CommitResult commit();

	std::string m_filePath;
	std::string m_tempPath;
	HttpHeaderMap m_requestHeaders;
	FdFileStream m_file;
	int m_dirFd = -1; // pinned verified parent directory (POSIX; -1 on Windows)
	std::size_t m_bytesWritten = 0;
	bool m_committed = false;
	bool m_overwrite = false;
	bool m_rejected = false; // the resolved temp location failed the jail check
	bool m_sharedArea = false; // the destination lives in the jail's share/ exchange subtree
#if !defined(_WIN32)
	// Attributes of the replaced file, replayed onto the committed inode when the client sent none.
	struct stat m_preservedSt
	{
	};
	bool m_hasPreserved = false;

	// The rename swapped in a fresh inode (0644/daemon owner): replay the replaced
	// file's attributes where the client sent no explicit header (applyFilePermission
	// keeps applying those); a non-root fchown failure warns and continues.
	void restorePreservedAttributes();
#endif

	// Default share/ uploads to 0644 despite the umask; an explicit header or replayed mode wins.
	void applySharedDefaultMode();
};
