#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#include "../../../common/HttpHeaderMap.h"

class Response;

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
		AlreadyExists,
		Failed
	};

	static bool isPathLengthValid(const std::string &filePath);
	static std::string makeTempPath(const std::string &uploadFilePath);

	FileUploadInfo(const std::string &uploadFilePath, const std::string &tempFilePath,
				   const HttpHeaderMap &requestHeaders, bool overwrite = false,
				   const std::string &allowedBaseDir = "");

	~FileUploadInfo();

	int fd() const { return m_file.fd(); }

	CommitResult commit();

	std::string m_filePath;
	std::string m_tempPath;
	HttpHeaderMap m_requestHeaders;
	FdFileStream m_file;
	int m_dirFd = -1;
	std::size_t m_bytesWritten = 0;
	bool m_committed = false;
	bool m_overwrite = false;
	bool m_rejected = false;
	bool m_sharedArea = false;
#if !defined(_WIN32)
	struct stat m_preservedSt
	{
	};
	bool m_hasPreserved = false;

	void restorePreservedAttributes();
#endif

	void applySharedDefaultMode();
};
