#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "../../../common/HttpHeaderMap.h"

class Response;

/// Minimal fd-backed stream with the ifstream/ofstream subset the transfer paths use. The descriptor was
/// jailed at open time and pins the inode: I/O cannot drift onto a path component swapped to a symlink.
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
	/// True once a read hit EOF; a zero gcount with eof() set is a clean end.
	bool eof() const { return m_eof; }
	int fd() const { return m_fd; }

	/// Chunk read: loops over partial reads; zero or negative gcount ends the transfer.
	std::streamsize read(char *buf, std::size_t size);
	std::streamsize gcount() const { return m_gcount; }

	/// Write the full buffer; good() turns false on a short write.
	void write(const char *buf, std::size_t size);
	/// No-op: unbuffered, every write already reached the kernel.
	void flush() {}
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
		/// A concurrent upload won the destination.
		AlreadyExists,
		Failed
	};

	static bool isPathLengthValid(const std::string &filePath);
	static std::string makeTempPath(const std::string &uploadFilePath);

	/// Temp-then-publish: stream into a temp file in the destination's directory and publish in one step, so
	/// the destination only ever appears complete. overwrite=true publishes by rename (atomic replace).
	/// principalWorkspaceDir scopes the workspaces/ subtree of the jail to the caller's own directory;
	/// empty keeps workspaces/ closed — only share/ or an external FileAllowedBaseDir stay open.
	FileUploadInfo(const std::string &uploadFilePath, const std::string &tempFilePath, const HttpHeaderMap &requestHeaders,
				   bool overwrite, const std::string &allowedBaseDir,
				   const std::string &principalWorkspaceDir);

	/// Unless the upload committed, drop the partial temp file: the destination never holds a partial file.
	~FileUploadInfo();

	/// The committed file's descriptor; stays open across commit on POSIX so the post-commit chmod rides the inode.
	int fd() const { return m_file.fd(); }

	/// Publish without replacing an existing destination: rename() would silently overwrite a concurrent winner; link() cannot.
	CommitResult commit();

	std::string m_filePath;
	std::string m_tempPath;
	HttpHeaderMap m_requestHeaders;
	FdFileStream m_file;
	/// Pinned verified parent directory (POSIX; -1 on Windows).
	int m_dirFd = -1;
	std::size_t m_bytesWritten = 0;
	bool m_committed = false;
	bool m_overwrite = false;
	/// The resolved temp location failed the jail check.
	bool m_rejected = false;
	/// The destination lives in the jail's share/ exchange subtree.
	bool m_sharedArea = false;
#if !defined(_WIN32)
	/// Attributes of the replaced file, replayed onto the committed inode when the client sent none.
	struct stat m_preservedSt{};
	bool m_hasPreserved = false;

	/// Replay the replaced file's owner/mode where the client sent no explicit header; a non-root fchown failure warns.
	void restorePreservedAttributes();
#endif

	/// Default share/ uploads to 0644 despite the umask; an explicit header or replayed mode wins.
	void applySharedDefaultMode();
};
