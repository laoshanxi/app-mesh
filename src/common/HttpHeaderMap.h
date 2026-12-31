#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <utility>

#include <msgpack.hpp>

// Fast, locale-independent ASCII tolower; HTTP headers are strictly ASCII (RFC 7230).
inline char ascii_tolower(char c)
{
	unsigned char uc = static_cast<unsigned char>(c);
	if (uc >= 'A' && uc <= 'Z')
	{
		return static_cast<char>(uc + ('a' - 'A'));
	}
	return c;
}

#if __cplusplus >= 202002L

struct CiHash
{
	using is_transparent = void;

	std::size_t operator()(std::string_view sv) const
	{
		// FNV-1a 64-bit for better distribution than std::hash.
		constexpr uint64_t FNV_prime = 1099511628211ULL;
		constexpr uint64_t FNV_offset_basis = 14695981039346656037ULL;

		uint64_t hash = FNV_offset_basis;
		for (char c : sv)
		{
			hash ^= static_cast<unsigned char>(ascii_tolower(c));
			hash *= FNV_prime;
		}
		return static_cast<std::size_t>(hash);
	}
};

struct CiEqual
{
	using is_transparent = void;

	bool operator()(std::string_view l, std::string_view r) const
	{
		if (l.size() != r.size())
			return false;
		return std::equal(
			l.begin(), l.end(), r.begin(), [](char a, char b)
			{ return ascii_tolower(static_cast<unsigned char>(a)) == ascii_tolower(static_cast<unsigned char>(b)); });
	}
};

#else
// C++17: Custom hasher/equal but no transparent lookup support in unordered_map

struct CiHash
{
	std::size_t operator()(const std::string &s) const
	{
		// FNV-1a 64-bit for better distribution than std::hash.
		constexpr uint64_t FNV_prime = 1099511628211ULL;
		constexpr uint64_t FNV_offset_basis = 14695981039346656037ULL;

		uint64_t hash = FNV_offset_basis;
		for (char c : s)
		{
			hash ^= static_cast<unsigned char>(ascii_tolower(c));
			hash *= FNV_prime;
		}
		return static_cast<std::size_t>(hash);
	}
};

struct CiEqual
{
	bool operator()(const std::string &l, const std::string &r) const
	{
		if (l.size() != r.size())
			return false;
		return std::equal(
			l.begin(), l.end(), r.begin(), [](char a, char b)
			{ return ascii_tolower(static_cast<unsigned char>(a)) == ascii_tolower(static_cast<unsigned char>(b)); });
	}
};

#endif

/// Keys are stored in lower-case.
class HttpHeaderMap
{
public:
	using MapType = std::unordered_map<std::string, std::string, CiHash, CiEqual>;

	// StringParam: use string_view for C++20+ heterogeneous lookup, otherwise const string&
#if __cplusplus >= 202002L
	using StringParam = std::string_view;
#else
	using StringParam = const std::string &;
#endif

	using iterator = MapType::iterator;
	using const_iterator = MapType::const_iterator;
	using value_type = MapType::value_type;

	HttpHeaderMap() = default;

	HttpHeaderMap(std::initializer_list<std::pair<std::string, std::string>> init)
	{
		m_headers.reserve(init.size());
		for (const auto &kv : init)
		{
			m_headers.emplace(normalize(kv.first), kv.second);
		}
	}

	template <typename AssocContainer, typename = std::enable_if_t<std::is_convertible_v<
										   typename AssocContainer::value_type, std::pair<std::string, std::string>>>>
	explicit HttpHeaderMap(const AssocContainer &other)
	{
		for (const auto &kv : other)
		{
			m_headers.emplace(normalize(kv.first), kv.second);
		}
	}

	std::string &operator[](const std::string &key) { return m_headers[normalize(key)]; }

	std::string &operator[](std::string &&key) { return m_headers[normalize(std::move(key))]; }

	template <typename K, typename V> std::pair<iterator, bool> emplace(K &&key, V &&value)
	{
		return m_headers.emplace(normalize(std::string(std::forward<K>(key))), std::forward<V>(value));
	}

	size_t erase(StringParam key)
	{
#if __cplusplus >= 202002L
		auto it = m_headers.find(key);
		if (it != m_headers.end())
		{
			m_headers.erase(it);
			return 1;
		}
		return 0;
#else
		auto it = m_headers.find(std::string(key));
		if (it != m_headers.end())
		{
			m_headers.erase(it);
			return 1;
		}
		return 0;
#endif
	}

	iterator find(StringParam key)
	{
#if __cplusplus >= 202002L
		return m_headers.find(key);
#else
		return m_headers.find(std::string(key));
#endif
	}

	const_iterator find(StringParam key) const
	{
#if __cplusplus >= 202002L
		return m_headers.find(key);
#else
		return m_headers.find(std::string(key));
#endif
	}

	[[nodiscard]] bool contains(StringParam key) const noexcept
	{
#if __cplusplus >= 202002L
		return m_headers.contains(key);
#else
		return m_headers.find(std::string(key)) != m_headers.end();
#endif
	}

	size_t count(StringParam key) const
	{
#if __cplusplus >= 202002L
		return m_headers.count(key);
#else
		return m_headers.count(std::string(key));
#endif
	}

	std::string get(StringParam key, const std::string &defaultValue = "") const
	{
		auto it = find(key);
		return it != m_headers.end() ? it->second : defaultValue;
	}

	void clear() noexcept { m_headers.clear(); }
	bool empty() const noexcept { return m_headers.empty(); }
	size_t size() const noexcept { return m_headers.size(); }

	iterator begin() noexcept { return m_headers.begin(); }
	iterator end() noexcept { return m_headers.end(); }
	const_iterator begin() const noexcept { return m_headers.begin(); }
	const_iterator end() const noexcept { return m_headers.end(); }
	const_iterator cbegin() const noexcept { return m_headers.cbegin(); }
	const_iterator cend() const noexcept { return m_headers.cend(); }

	template <typename Packer> void msgpack_pack(Packer &pk) const { pk.pack(m_headers); }

	void msgpack_unpack(const msgpack::object &obj)
	{
		if (obj.type != msgpack::type::MAP)
		{
			throw msgpack::type_error();
		}

		m_headers.clear();
		m_headers.reserve(obj.via.map.size);

		// Iterate the raw msgpack kv pairs directly to avoid an intermediate map allocation.
		const auto *kv_ptr = obj.via.map.ptr;
		const auto *kv_end = kv_ptr + obj.via.map.size;

		for (; kv_ptr != kv_end; ++kv_ptr)
		{
			std::string key;
			kv_ptr->key.convert(key);

			std::string val;
			kv_ptr->val.convert(val);

			m_headers.emplace(normalize(std::move(key)), std::move(val));
		}
	}

private:
	static std::string normalize(std::string key)
	{
		std::transform(key.begin(), key.end(), key.begin(), ascii_tolower);
		return key;
	}

	MapType m_headers;
};
