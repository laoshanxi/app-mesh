#pragma once

#if defined(_WIN32)
#include <windows.h>

namespace os
{
	class HandleRAII
	{
	public:
		explicit HandleRAII(HANDLE handle = INVALID_HANDLE_VALUE) : m_handle(handle) {}

		~HandleRAII()
		{
			if (m_handle != INVALID_HANDLE_VALUE && m_handle != NULL)
			{
				CloseHandle(m_handle);
			}
		}

		HandleRAII(const HandleRAII &) = delete;
		HandleRAII &operator=(const HandleRAII &) = delete;

		HandleRAII(HandleRAII &&other) noexcept : m_handle(other.m_handle) { other.m_handle = INVALID_HANDLE_VALUE; }

		HandleRAII &operator=(HandleRAII &&other) noexcept
		{
			if (this != &other)
			{
				reset();
				m_handle = other.m_handle;
				other.m_handle = INVALID_HANDLE_VALUE;
			}
			return *this;
		}

		void reset(HANDLE newHandle = INVALID_HANDLE_VALUE)
		{
			if (m_handle != INVALID_HANDLE_VALUE && m_handle != NULL)
			{
				CloseHandle(m_handle);
			}
			m_handle = newHandle;
		}

		HANDLE release()
		{
			HANDLE temp = m_handle;
			m_handle = INVALID_HANDLE_VALUE;
			return temp;
		}

		HANDLE get() const { return m_handle; }

		bool valid() const { return m_handle != INVALID_HANDLE_VALUE && m_handle != NULL; }

		operator HANDLE() const { return m_handle; }

	private:
		HANDLE m_handle;
	};
}
#endif
