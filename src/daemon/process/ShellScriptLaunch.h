#pragma once

#include <string>

#include <json/json.h>

struct ShellAppFileGen
{
	/// ownerWorkspaceDir bounds the recursive chown of working_dir; the chown is skipped outside it.
	explicit ShellAppFileGen(const std::string &name, const std::string &cmd, const std::string &execUser, bool sessionLogin,
							 const std::string &workingDir, const std::string &ownerWorkspaceDir);
	virtual ~ShellAppFileGen();
	const std::string &getShellStartCmd() const { return m_shellCmd; };
	const std::string &getShellFileName() const { return m_fileName; };
	/// The directory the generated script changes into.
	const std::string &workingDir() const { return m_workingDir; };
	const bool isUsingSudo() const { return m_usingSudo; };
	/// Target user of the sudo login wrapper, empty when sudo is unused.
	const std::string &sudoUser() const { return m_sudoUser; };

private:
	std::string m_cmd;
	std::string m_shellCmd;
	std::string m_fileName;
	std::string m_sudoUser;
	std::string m_workingDir;
	bool m_usingSudo{false};
};

/// Replace `bash <script>` with inline script text and tolerant cd when the Docker image lacks the host working directory.
void inlineShellScriptCmd(Json::Value &createBody);
