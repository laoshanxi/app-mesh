#pragma once

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <crt_externs.h>
#endif

static char **CMD_ARGV = 0;
constexpr auto VALGRIND_CMD = "/usr/bin/valgrind";
constexpr auto VALGRIND_ENABLE_FILE = ".valgrind";
constexpr auto VALGRIND_STOP_FILE = ".valgrind.stop";
constexpr auto VALGRIND_CHILD_ENV_FLAG = "VALGRIND_PARENT_ENV_FLAG";
constexpr auto VALGRIND_ENV_RUN_ONCE = "VALGRIND_ENV_RUN_ONCE";
// Enable: touch <binary>.valgrind; stop: touch <binary>.valgrind.stop; report: <binary>.valgrind.<pid>.log.

/// argv from main(); set 0 if the application has no arguments.
#define VALGRIND_ENTRYPOINT(argv)                                                                                           \
	CMD_ARGV = argv;                                                                                                        \
	valgrind_main();

static bool RUN_ONE_TIME = false;
#define VALGRIND_ENTRYPOINT_ONE_TIME(argv)                                                                                  \
	RUN_ONE_TIME = true;                                                                                                    \
	VALGRIND_ENTRYPOINT(argv);

std::string binaryName()
{
#if defined(__APPLE__)
	return getprogname();
#else
	extern char *program_invocation_short_name;
	return program_invocation_short_name;
#endif
}

std::string getExecutablePath()
{
	std::string path;
	char buf[1024] = {0};
	int len = sizeof(buf);
	int rslt = readlink("/proc/self/exe", buf, len - 1);
	if (rslt >= 0 && rslt < len - 1)
	{
		path = buf;
	}
	return path;
}

std::string getFullCommandLine()
{
	auto path = getExecutablePath();
	int i = 1;
	while (CMD_ARGV && CMD_ARGV[i])
	{
		path += " ";
		path += CMD_ARGV[i];
		++i;
	}
	return path;
}

bool binaryExtensionExist(const char *fileSuffix)
{
	auto cmdPath = getExecutablePath() + fileSuffix;
	if (access(cmdPath.c_str(), 0) == 0)
	{
		return true;
	}
	return false;
}

bool isValgrindEnabled()
{
	bool valgrindEnabled = binaryExtensionExist(VALGRIND_ENABLE_FILE);
	return (access(VALGRIND_CMD, 0) == 0 && valgrindEnabled && !binaryExtensionExist(VALGRIND_STOP_FILE));
}

void *valgrindStopMonitorThread(void *)
{
	while (true)
	{
		if (binaryExtensionExist(VALGRIND_STOP_FILE))
		{
			exit(0);
		}
		sleep(1);
	}
}

void valgrind_main()
{
	if (!isValgrindEnabled())
		return;

	const char *childFlag = getenv(VALGRIND_CHILD_ENV_FLAG);
	if (!childFlag)
	{
		if (::access(VALGRIND_CMD, 0) != 0)
		{
			printf("no valgrind installed\n");
			return;
		}
		// Parent phase: start a valgrind child and wait here; the child inherits this environment.
		std::string valgrindStartCmd = VALGRIND_CMD;
		valgrindStartCmd +=
			" --tool=memcheck --trace-children=no --leak-check=full --show-reachable=yes --error-limit=no --log-file=";
		valgrindStartCmd += binaryName();
		valgrindStartCmd += ".valgrind.%p.log ";
		valgrindStartCmd += getFullCommandLine();

		std::string env = std::string(VALGRIND_CHILD_ENV_FLAG) + "=" + VALGRIND_CHILD_ENV_FLAG;
		putenv(strdup(env.c_str()));
		if (RUN_ONE_TIME)
		{
			std::string runOnceEnv = std::string(VALGRIND_ENV_RUN_ONCE) + "=" + VALGRIND_ENV_RUN_ONCE;
			putenv(strdup(runOnceEnv.c_str()));
			puts(runOnceEnv.c_str());
		}
		puts(valgrindStartCmd.c_str());
		int pid = system(valgrindStartCmd.c_str());
		if (pid > 0)
		{
			waitpid(pid, NULL, 0);
		}
		exit(0);
	}
	else
	{
		// Child phase (already running under valgrind): start the stop-file monitor thread and continue.
		pthread_t t_id;
		pthread_create(&t_id, NULL, valgrindStopMonitorThread, NULL);
		if (getenv(VALGRIND_ENV_RUN_ONCE))
		{
			std::string valgrindEnableFile = getExecutablePath() + VALGRIND_ENABLE_FILE;
			unlink(valgrindEnableFile.c_str());
			printf("Run for one time, remove : %s\n", valgrindEnableFile.c_str());
		}
	}
}
