#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdarg>
#include <cstdlib>
#include <errno.h>
#include <fstream>
#include <future>
#include <iterator>
#include <list>
#include <locale>
#include <random>
#include <stdexcept>
#include <string>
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

#include <drogon/utils/Utilities.h>
#include <json/json.h>

#include "Utility.h"

std::string Utility::encode64(const std::string &val) { return drogon::utils::base64Encode(val); }

std::string Utility::decode64(const std::string &val) { return drogon::utils::base64Decode(val); }

std::string Utility::encodeURIComponent(const std::string &str)
{
	std::ostringstream escaped;
	escaped.fill('0');
	escaped << std::hex;

	for (char c : str)
	{
		// JavaScript's encodeURIComponent escapes all characters except:
		// A-Z a-z 0-9 - _ . ! ~ * ' ( )
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' ||
			c == ')')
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
			if (i + 2 < encoded.size() && std::isxdigit(static_cast<unsigned char>(encoded[i + 1])) &&
				std::isxdigit(static_cast<unsigned char>(encoded[i + 2])))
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

std::string Utility::localEncodingToUtf8(const std::string &ansi)
{
#if defined(_WIN32)
	if (ansi.empty())
		return {};

	int wideLen = MultiByteToWideChar(CP_ACP, 0, ansi.data(), static_cast<int>(ansi.size()), nullptr, 0);
	if (wideLen <= 0)
		return {};

	std::wstring wideStr(wideLen, L'\0');
	MultiByteToWideChar(CP_ACP, 0, ansi.data(), static_cast<int>(ansi.size()), wideStr.data(), wideLen);

	int utf8Len = WideCharToMultiByte(CP_UTF8, 0, wideStr.data(), wideLen, nullptr, 0, nullptr, nullptr);
	if (utf8Len <= 0)
		return {};

	std::string utf8Str(utf8Len, '\0');
	WideCharToMultiByte(CP_UTF8, 0, wideStr.data(), wideLen, utf8Str.data(), utf8Len, nullptr, nullptr);

	return utf8Str;
#else
	return ansi;
#endif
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
		{936, "GBK"},
		{950, "BIG5"},
		{932, "SHIFT_JIS"},
		{54936, "GB18030"},
		{949, "EUC-KR"},
		{1252, "CP1252"},
		{1251, "CP1251"},
		{0, nullptr}
	};

#if !defined(_WIN32)
	enum IconvOutcome
	{
		ICONV_REJECTED,
		ICONV_ACCEPTED,
		ICONV_SPLIT_TAIL
	};

	// Strict conversion (no //TRANSLIT): the first invalid sequence rejects the candidate.
	// ICONV_SPLIT_TAIL: output holds the converted prefix, tailBytes the unconverted trailing count.
	IconvOutcome iconvToUtf8(const std::string &input, const char *fromCode, std::string &output, size_t &tailBytes)
	{
		output.clear();
		tailBytes = 0;

		iconv_t cd = iconv_open("UTF-8", fromCode);
		if (cd == reinterpret_cast<iconv_t>(-1))
		{
			return ICONV_REJECTED;
		}

		std::string out(input.size() * 3 + 4, '\0');
// iconv's inbuf parameter is `char **` on glibc and Apple's SDK, but
// `const char **` on standalone GNU libiconv. Apple defines _LIBICONV_VERSION
// for compatibility while keeping the POSIX signature, so exclude it.
#if defined(_LIBICONV_VERSION) && !defined(__APPLE__) && !defined(__GLIBC__)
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
				break;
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
			return {0, false};
		for (size_t j = 1; j < len; ++j)
		{
			if ((static_cast<unsigned char>(input[i + j]) & 0xC0) != 0x80)
				return {0, false};
		}
		return {len, true};
	}

	std::pair<size_t, size_t> utf8MultibyteEvidence(const std::string &input)
	{
		size_t count = 0, covered = 0;
		for (size_t i = 0; i < input.size();)
		{
			const auto [len, valid] = utf8SequenceAt(input, i);
			if (len > 1 && valid)
			{
				++count;
				covered += len;
			}
			i += len > 0 ? len : 1;
		}
		return {count, covered};
	}

	// Keep valid UTF-8 and replace each stray byte with U+FFFD.
	std::string utf8ReplaceInvalid(const std::string &input)
	{
		std::string out;
		out.reserve(input.size());
		for (size_t i = 0; i < input.size();)
		{
			const auto [len, valid] = utf8SequenceAt(input, i);
			if (valid)
			{
				out.append(input, i, len);
				i += len;
			}
			else
			{
				out.append("\xEF\xBF\xBD");
				++i;
			}
		}
		return out;
	}

	// GBK/CJK code pages and CP1252 accept almost any byte string, so strict acceptance alone is weak evidence;
	// with >= 2 multi-byte UTF-8 sequences covering half the buffer, treat as UTF-8 and replace only stray bytes.
	bool utf8EvidenceBeatsCandidate(const std::string &input)
	{
		const auto [count, covered] = utf8MultibyteEvidence(input);
		return count >= 2 && covered * 2 >= input.size();
	}
#endif
}

std::string Utility::fileBytesToUtf8(const std::string &input)
{
#ifdef _WIN32
	if (input.empty())
		return input;

	if (input.size() >= 3 && static_cast<unsigned char>(input[0]) == 0xEF && static_cast<unsigned char>(input[1]) == 0xBB &&
		static_cast<unsigned char>(input[2]) == 0xBF)
	{
		return input.substr(3);
	}

	if (input.size() >= 2 && static_cast<unsigned char>(input[0]) == 0xFF && static_cast<unsigned char>(input[1]) == 0xFE)
	{
		const wchar_t *wstr = reinterpret_cast<const wchar_t *>(input.data() + 2);
		int len = (input.size() - 2) / 2;

		int utf8Len = WideCharToMultiByte(CP_UTF8, 0, wstr, len, nullptr, 0, nullptr, nullptr);
		if (utf8Len == 0)
			return input;

		std::string result(utf8Len, 0);
		WideCharToMultiByte(CP_UTF8, 0, wstr, len, &result[0], utf8Len, nullptr, nullptr);
		return result;
	}

	if (input.size() >= 2 && static_cast<unsigned char>(input[0]) == 0xFE && static_cast<unsigned char>(input[1]) == 0xFF)
	{
		std::wstring wstr;
		wstr.resize((input.size() - 2) / 2);
		for (size_t i = 0; i < wstr.size(); ++i)
		{
			wstr[i] = static_cast<wchar_t>((static_cast<unsigned char>(input[2 + i * 2]) << 8) |
										   static_cast<unsigned char>(input[2 + i * 2 + 1]));
		}

		int utf8Len = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), wstr.length(), nullptr, 0, nullptr, nullptr);
		if (utf8Len == 0)
			return input;

		std::string result(utf8Len, 0);
		WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), wstr.length(), &result[0], utf8Len, nullptr, nullptr);
		return result;
	}

	if (isValidUTF8(input))
	{
		return input;
	}

	for (const EncodingCandidate &candidate : ENCODING_CANDIDATES)
	{
		std::string result = convertToUTF8(input, candidate.codepage);
		if (!result.empty())
		{
			return result;
		}
	}

	return input;
#else
	if (input.empty())
		return input;

	if (input.size() >= 3 && static_cast<unsigned char>(input[0]) == 0xEF && static_cast<unsigned char>(input[1]) == 0xBB &&
		static_cast<unsigned char>(input[2]) == 0xBF)
	{
		return input.substr(3);
	}

	if (input.size() >= 2)
	{
		// UTF-16 BOM: convert complete 16-bit units (a trailing odd byte is dropped, mirroring the Windows path);
		// keep the original bytes when the payload is not decodable.
		const bool utf16Le = static_cast<unsigned char>(input[0]) == 0xFF && static_cast<unsigned char>(input[1]) == 0xFE;
		const bool utf16Be = static_cast<unsigned char>(input[0]) == 0xFE && static_cast<unsigned char>(input[1]) == 0xFF;
		if (utf16Le || utf16Be)
		{
			const size_t units = (input.size() - 2) / 2;
			std::string converted;
			size_t tailBytes = 0;
			if (iconvToUtf8(input.substr(2, units * 2), utf16Le ? "UTF-16LE" : "UTF-16BE", converted, tailBytes) ==
					ICONV_ACCEPTED &&
				!converted.empty())
			{
				return converted;
			}
			return input;
		}
	}

	if (isValidUTF8(input))
	{
		return input;
	}

	// A chunk boundary can cut a UTF-8 character: the incomplete tail must not trigger GBK re-detection below,
	// since the prefix is already correct UTF-8 and the tail bytes continue in the next chunk.
	const size_t tail = utf8IncompleteTailBytes(input);
	if (tail > 0 && isValidUTF8(input.substr(0, input.size() - tail)))
	{
		return input;
	}

	// First strictly-converting candidate wins; an EINVAL split tail passes through unchanged for the next chunk.
	for (const EncodingCandidate &candidate : ENCODING_CANDIDATES)
	{
		if (candidate.iconvName == nullptr)
		{
			continue;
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

	// No candidate matched: keep the original bytes; JSON serialization replaces invalid UTF-8 with U+FFFD.
	return input;
#endif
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
			if (i + 3 >= len || (bytes[i + 1] & 0xC0) != 0x80 || (bytes[i + 2] & 0xC0) != 0x80 ||
				(bytes[i + 3] & 0xC0) != 0x80)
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

size_t Utility::utf8LeadByteLength(unsigned char c)
{
	if (c >= 0xC2 && c <= 0xDF)
		return 2;
	if (c >= 0xE0 && c <= 0xEF)
		return 3;
	if (c >= 0xF0 && c <= 0xF4)
		return 4;
	return 0;
}

size_t Utility::utf8IncompleteTailBytes(const std::string &str)
{
	const size_t len = str.size();

	size_t run = 0;
	while (run < 3 && run < len && (static_cast<unsigned char>(str[len - 1 - run]) & 0xC0) == 0x80)
	{
		++run;
	}
	if (run == len)
	{
		return 0;
	}

	const unsigned char lead = static_cast<unsigned char>(str[len - 1 - run]);
	const size_t leadLength = utf8LeadByteLength(lead);
	return leadLength > 0 && run < leadLength - 1 ? run + 1 : 0;
}

std::string Utility::convertToUTF8(const std::string &input, unsigned int codepage)
{
#ifdef _WIN32
	if (input.empty())
		return "";

	int wideLen = MultiByteToWideChar(codepage, 0, input.c_str(), input.length(), nullptr, 0);
	if (wideLen == 0)
		return "";

	std::wstring wideStr(wideLen, 0);
	if (MultiByteToWideChar(codepage, 0, input.c_str(), input.length(), &wideStr[0], wideLen) == 0)
	{
		return "";
	}

	int utf8Len = WideCharToMultiByte(CP_UTF8, 0, wideStr.c_str(), wideStr.length(), nullptr, 0, nullptr, nullptr);
	if (utf8Len == 0)
		return "";

	std::string result(utf8Len, 0);
	if (WideCharToMultiByte(CP_UTF8, 0, wideStr.c_str(), wideStr.length(), &result[0], utf8Len, nullptr, nullptr) == 0)
	{
		return "";
	}

	return result;
#else
	return "";
#endif
}
