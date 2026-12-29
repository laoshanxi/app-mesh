#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <vector>

struct AppLogFile
{
	explicit AppLogFile(const std::string &appName, int index = 0);
	virtual ~AppLogFile();
	void increaseIndex();
	const std::string getFileName() const;
	/// A same-name successor instance owns the file; stop deleting it on destruction.
	void detachFile();

private:
	std::string m_fileName;
	int m_index;
	bool m_ownsFile = true;
};

class LogFileQueue
{
public:
	explicit LogFileQueue(const std::string &baseFileName, int queueSize);
	virtual ~LogFileQueue();
	void enqueue();
	/// Register the head file without rotating; attach paths use this (no spawn, no truncation).
	void ensureHead();
	int size();
	const std::string getFileName(int index);
	/// Stop deleting the name-derived files; a same-name successor instance owns them.
	void detachFiles();

private:
	// enqueue() (spawn) races with size()/getFileName() (REST); guard the queue vector.
	mutable std::mutex m_mutex;
	std::vector<std::shared_ptr<AppLogFile>> m_fileQueue;
	const std::string m_baseFileName;
	const int m_queueSize;
	bool m_sweepFiles = true;
};
