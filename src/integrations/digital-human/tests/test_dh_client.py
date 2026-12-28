"""dh_client.make_client 凭据选择测试：静态 token 优先，否则 SDK ClientCredentialsProvider，均无则报错。"""

import os

import pytest

import dh_client
from appmesh import AppMeshClient, ClientCredentialsProvider


def _credential_file(path, client_id="appmesh-digital-human", secret="a" * 64):
	path.write_text(f"client_id={client_id}\nsecret={secret}\n", encoding="utf-8")
	return path


def test_static_token_wins(tmp_path, monkeypatch):
	monkeypatch.setenv("APPMESH_BEARER_TOKEN", "t0")
	monkeypatch.setenv("DH_CLIENT_CREDENTIAL_FILE", str(tmp_path / "p"))  # 同时存在时静态优先
	c = dh_client.make_client()
	assert isinstance(c, AppMeshClient)
	assert c._token_provider is not None
	token = c._token_provider.get_access_token()
	assert token == "t0"


def test_provider_from_credential_file(tmp_path, monkeypatch):
	creds = _credential_file(tmp_path / "dh-client.credentials")
	monkeypatch.delenv("APPMESH_BEARER_TOKEN", raising=False)
	monkeypatch.setenv("DH_CLIENT_CREDENTIAL_FILE", str(creds))
	monkeypatch.setenv("DH_TOKEN_URL", "http://127.0.0.1:6065")
	c = dh_client.make_client()
	assert isinstance(c, AppMeshClient)
	assert isinstance(c._token_provider, ClientCredentialsProvider)
	assert c._token_provider.client_id == "appmesh-digital-human"
	assert c._token_provider._credential_file == str(creds)
	# 凭据文件每次授予时重读：轮换免重启
	_credential_file(creds, secret="b" * 64)
	assert c._token_provider._read_credential_file(str(creds)) == ("appmesh-digital-human", "b" * 64)


def test_missing_or_bad_credentials_raise(monkeypatch, tmp_path):
	monkeypatch.delenv("APPMESH_BEARER_TOKEN", raising=False)
	monkeypatch.setenv("DH_CLIENT_CREDENTIAL_FILE", str(tmp_path / "nope"))  # 文件不存在
	with pytest.raises(RuntimeError):
		dh_client.make_client()
	empty = tmp_path / "empty"
	empty.write_text("", encoding="utf-8")
	monkeypatch.setenv("DH_CLIENT_CREDENTIAL_FILE", str(empty))  # SDK 的 ValueError 统一转为 RuntimeError
	with pytest.raises(RuntimeError, match="凭据不可用"):
		dh_client.make_client()
	creds = _credential_file(tmp_path / "creds")
	monkeypatch.setenv("DH_CLIENT_CREDENTIAL_FILE", str(creds))
	monkeypatch.setenv("DH_TOKEN_URL", "http://10.0.0.5:6065")  # 非回环明文 URL 被 SDK 拒绝
	with pytest.raises(RuntimeError, match="凭据不可用"):
		dh_client.make_client()
	monkeypatch.delenv("DH_TOKEN_URL", raising=False)
	monkeypatch.delenv("DH_CLIENT_CREDENTIAL_FILE", raising=False)
	monkeypatch.setenv("DH_TEAM", "no-such-team")  # 隔离：不依赖本机 runtime 目录状态
	with pytest.raises(RuntimeError):  # 无任何凭据且约定路径为空
		dh_client.make_client()


def test_token_url_normalized(monkeypatch):
	monkeypatch.delenv("DH_TOKEN_URL", raising=False)
	assert dh_client._token_url() == "http://127.0.0.1:6065/auth/token"
	monkeypatch.setenv("DH_TOKEN_URL", "http://127.0.0.1:6065/")
	assert dh_client._token_url() == "http://127.0.0.1:6065/auth/token"
	monkeypatch.setenv("DH_TOKEN_URL", "http://10.0.0.5:6065/auth/token")
	assert dh_client._token_url() == "http://10.0.0.5:6065/auth/token"
