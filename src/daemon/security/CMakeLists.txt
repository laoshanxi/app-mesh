# src/daemon/security/CMakeLists.txt

# --- Define library ---
set(SRC_LIST
  AccessTokenStore.cpp
  AuthReplicator.cpp
  AuthReplicationTokens.cpp
  ClusterNodes.cpp
  AuthorizationEngine.cpp
  AuthorizationStore.cpp
  HMACVerifier.cpp
  InternalCapability.cpp
  OidcTokenVerifier.cpp
  Principal.cpp
  ReplayGuard.cpp
  ReplicationSnapshot.cpp
  RequestHardening.cpp
  RequestSignature.cpp
  TenancyStore.cpp
  SecretProtector.cpp
  Security.cpp
  SecurityOidc.cpp
  SharedMemory.cpp
  VaultClient.cpp
)
add_library(security STATIC ${SRC_LIST})
add_library(${PROJECT_NAME}::security ALIAS security)

# --- Linking ---
# spdlog: keep the inline registry out of these objects (see rest/CMakeLists.txt).
target_link_libraries(security PRIVATE spdlog::spdlog)
if(NOT APPLE AND NOT WIN32)
  target_link_libraries(security
    PRIVATE
      rt
  )
endif()
