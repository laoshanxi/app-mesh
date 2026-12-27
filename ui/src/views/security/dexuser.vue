<template>
  <div class="app-container dexuser-container">
    <h1 class="page-title">Users</h1>
    <el-alert
      type="info" :closable="false" show-icon
      title="User administration is loopback-only"
    >
      <p>
        The bundled dexuser administration UI is not forwarded through the web gateway.
        It is off by default and, when enabled with APPMESH_AUTH_ADMIN_UI=on, listens only
        on the daemon host at http://127.0.0.1:6068.
      </p>
      <p>Open an SSH tunnel from your workstation, then browse to the loopback address:</p>
      <pre>ssh -L 6068:127.0.0.1:6068 &lt;host&gt;</pre>
      <p>
        <code>appmesh-auth.sh add-user</code> and <code>appmesh-auth.sh delete-user</code>
        also use this loopback administration service, so enable it for those commands too.
      </p>
    </el-alert>
  </div>
</template>

<script>
// The administration UI is never proxied by the web gateway: it is a local-only
// tool and must not be reachable through any published port or reverse proxy.
export default {
  name: "DexUserAdmin",
};
</script>

<style scoped>
.dexuser-container {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
}

.dexuser-container pre {
  margin: 8px 0;
}
</style>
