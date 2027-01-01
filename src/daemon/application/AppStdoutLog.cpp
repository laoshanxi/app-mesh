#include "AppStdoutLog.h"

#include "../../common/Utility.h"

namespace
{
	// Shared by AppLogFile::getFileName() and the queue's disk scan; the scan must not
	// probe through an AppLogFile instance because its destructor deletes the file.
	std::string logFileName(const std::string &baseFileName, int index)
	{
		return index ? Utility::stringFormat("%s.%d", baseFileName.c_str(), index) : baseFileName;
	}
}

AppLogFile::AppLogFile(const std::string &appName, int index) : m_fileName(appName), m_index(index) {}

AppLogFile::~AppLogFile()
{
	if (m_ownsFile)
		Utility::removeFile(getFileName());
}

void AppLogFile::increaseIndex()
{
	const static char fname[] = "AppLogFile::increaseIndex() ";

	auto oldFile = getFileName();
	m_index++;
	auto newFile = getFileName();
	if (Utility::isFileExist(newFile))
		Utility::removeFile(newFile);
	std::error_code renameError;
	fs::rename(oldFile, newFile, renameError);
	if (Utility::isFileExist(oldFile) && renameError)
	{
		LOG_ERR << fname << "Failed to rename file <" << oldFile << "> to <" << newFile << ">: " << renameError.message();
	}
	else
	{
		// A rotation prefix backup belongs to the file just renamed: move it too so each queue slot
		// keeps the backup of the run that wrote it.
		auto oldBak = oldFile + STDOUT_BAK_POSTFIX;
		if (Utility::isFileExist(oldBak))
		{
			auto newBak = newFile + STDOUT_BAK_POSTFIX;
			if (Utility::isFileExist(newBak))
				Utility::removeFile(newBak);
			std::error_code bakRenameError;
			fs::rename(oldBak, newBak, bakRenameError);
			if (bakRenameError)
				LOG_ERR << fname << "Failed to rename file <" << oldBak << "> to <" << newBak << ">: " << bakRenameError.message();
		}
		LOG_DBG << fname << "File <" << newFile << "> created";
	}
}

const std::string AppLogFile::getFileName() const { return logFileName(m_fileName, m_index); }

void AppLogFile::detachFile() { m_ownsFile = false; }

LogFileQueue::LogFileQueue(const std::string &baseFileName, int queueSize)
	: m_baseFileName(baseFileName), m_queueSize(queueSize + 1)
{
	// Adopt files left by a previous daemon run so the first enqueue() rolls them;
	// otherwise the next spawn's truncating open would erase the previous output.
	for (int i = 0; i < m_queueSize; i++)
	{
		if (Utility::isFileExist(logFileName(m_baseFileName, i)))
			m_fileQueue.push_back(std::make_shared<AppLogFile>(m_baseFileName, i));
	}
}

LogFileQueue::~LogFileQueue()
{
	if (!m_sweepFiles)
		return;
	for (int i = 0; i < m_queueSize; i++)
	{
		AppLogFile autoDeleteFile(m_baseFileName, i);
	}
}

void LogFileQueue::enqueue()
{
	std::lock_guard guard(m_mutex);
	if (static_cast<int>(m_fileQueue.size()) >= m_queueSize)
	{
		m_fileQueue.pop_back();
	}
	for (auto it = m_fileQueue.rbegin(); it != m_fileQueue.rend(); it++)
	{
		(*it)->increaseIndex();
	}
	auto file = std::make_shared<AppLogFile>(m_baseFileName);
	m_fileQueue.insert(m_fileQueue.begin(), file);
}

void LogFileQueue::ensureHead()
{
	std::lock_guard guard(m_mutex);
	// Attach paths never rotate: the surviving process keeps writing the adopted head file.
	if (m_fileQueue.empty())
		m_fileQueue.insert(m_fileQueue.begin(), std::make_shared<AppLogFile>(m_baseFileName));
}

int LogFileQueue::size()
{
	std::lock_guard guard(m_mutex);
	return static_cast<int>(m_fileQueue.size());
}

const std::string LogFileQueue::getFileName(int index)
{
	std::lock_guard guard(m_mutex);
	if (index >= 0 && index < static_cast<int>(m_fileQueue.size()))
	{
		return m_fileQueue[index]->getFileName();
	}
	throw NotFoundException(Utility::stringFormat("no such index <%d> of stdout log file for <%s>", index,
												   fs::path(m_baseFileName).filename().string().c_str()));
}

void LogFileQueue::detachFiles()
{
	std::lock_guard guard(m_mutex);
	for (auto &file : m_fileQueue)
		file->detachFile();
	m_sweepFiles = false;
}
