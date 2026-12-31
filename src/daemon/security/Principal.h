#pragma once

#include <string>

#include <json/json.h>

/// Identity established by the configured Dex issuer.
/// Authorization keys derive from (issuer, subject) only; mutable display claims are excluded from ownership.
class Principal
{
public:
	enum class Kind
	{
		User,
		Service,
		System
	};

	Principal(std::string issuer, std::string subject, Kind kind = Kind::User);

	const std::string &id() const;
	const std::string &issuer() const;
	const std::string &subject() const;
	Kind kind() const;

	const std::string &displayName() const;
	const std::string &email() const;
	const std::string &connectorId() const;

	void displayName(std::string value);
	void email(std::string value);
	void connectorId(std::string value);

	Json::Value asJson() const;

	static std::string stableId(const std::string &issuer, const std::string &subject);
	static const char *kindName(Kind kind);

private:
	std::string m_id;
	std::string m_issuer;
	std::string m_subject;
	Kind m_kind;
	std::string m_displayName;
	std::string m_email;
	std::string m_connectorId;
};
