#pragma once

#include <cstdlib>

namespace os
{
	template <typename T> class MallocRAII
	{
	public:
		explicit MallocRAII(T *ptr = nullptr) : m_ptr(ptr) {}

		~MallocRAII()
		{
			if (m_ptr)
			{
				free(m_ptr);
			}
		}

		MallocRAII(const MallocRAII &) = delete;
		MallocRAII &operator=(const MallocRAII &) = delete;

		MallocRAII(MallocRAII &&other) noexcept : m_ptr(other.m_ptr) { other.m_ptr = nullptr; }

		MallocRAII &operator=(MallocRAII &&other) noexcept
		{
			if (this != &other)
			{
				reset();
				m_ptr = other.m_ptr;
				other.m_ptr = nullptr;
			}
			return *this;
		}

		void reset(T *newPtr = nullptr)
		{
			if (m_ptr)
			{
				free(m_ptr);
			}
			m_ptr = newPtr;
		}

		T *release()
		{
			T *temp = m_ptr;
			m_ptr = nullptr;
			return temp;
		}

		T *get() const { return m_ptr; }

		bool valid() const { return m_ptr != nullptr; }

		T &operator*() const { return *m_ptr; }
		T *operator->() const { return m_ptr; }
		operator T *() const { return m_ptr; }

	private:
		T *m_ptr;
	};
}
