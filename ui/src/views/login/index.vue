<template>
  <div class="login-container">
    <el-form class="login-form" label-position="left" @submit.prevent="providerLogin()">
      <div class="title-container">
        <h1 class="title">{{ appName }} Login</h1>
      </div>

      <el-alert
        v-if="authConfigError" type="error" :closable="false" show-icon class="auth-config-alert"
        title="Failed to load the authentication configuration"
      >
        <template #default>
          <span>Sign-in is unavailable — the service was unreachable.</span>
          <el-button size="small" text type="primary" :loading="authConfigLoading" @click="loadAuthConfig">
            Retry
          </el-button>
        </template>
      </el-alert>

      <el-button
        native-type="button" :loading="loading" type="primary" class="login-btn"
        @click.prevent="providerLogin()"
      >
        Sign in with SSO
      </el-button>
    </el-form>
  </div>
</template>

<script>
import { ElMessage } from "element-plus";
import { getAuthConfig, startAuthorizationLogin, completeAuthorizationWithCode, webRedirectUri } from "@/utils/oidc";
import { useUserStore } from "@/store/user";

export default {
  name: "Login",
  data() {
    return {
      appName: window.VUE_APP_TITLE || "App Mesh",
      loading: false,
      redirect: undefined,
      authConfigError: false,
      authConfigLoading: false,
    };
  },
  watch: {
    $route: {
      handler: function (route) {
        const redirect = route.query && route.query.redirect;
        // Don't redirect back to error pages
        this.redirect = (redirect && !redirect.startsWith('/401') && !redirect.startsWith('/404')) ? redirect : '/';
      },
      immediate: true,
    },
  },
  mounted() {
    this.loadAuthConfig();
  },
  beforeUnmount() {
    window.removeEventListener("message", this.onOAuthMessage);
  },

  methods: {
    // getAuthConfig already retries a transient gateway failure internally;
    // if it still fails, the alert keeps the state visible with a Retry affordance.
    loadAuthConfig() {
      this.authConfigLoading = true;
      getAuthConfig().then(() => {
        this.authConfigError = false;
      }).catch(() => {
        this.authConfigError = true;
      }).finally(() => {
        this.authConfigLoading = false;
      });
    },

    /** OAuth login (auth code + PKCE) in a popup; falls back to full-page redirect if blocked. */
    async providerLogin() {
      this.loading = true;
      try {
        const mode = await startAuthorizationLogin({ popup: true });
        if (mode !== "popup") return; // full-page redirect in progress
        window.addEventListener("message", this.onOAuthMessage);
      } catch (error) {
        this.loading = false;
        ElMessage({
          message: error.message || 'Login failed',
          type: 'error',
          duration: 5000
        });
      }
    },

    /** Receive the code from the login popup and finish the exchange. */
    async onOAuthMessage(event) {
      if (event.data?.type !== "appmesh-oauth") return;
      // The popup sits on the redirect_uri origin: this origin, or the browser entry when the
      // UI is opened under another address. Accept a post from that origin only.
      const entryOrigin = new URL(webRedirectUri(await getAuthConfig())).origin;
      if (event.origin !== window.location.origin && event.origin !== entryOrigin) return;
      window.removeEventListener("message", this.onOAuthMessage);
      try {
        await completeAuthorizationWithCode(event.data.code, event.data.state);
        await useUserStore().handleLoginSuccess();
        this.$router.push({ path: this.redirect || "/" });
      } catch (error) {
        this.loading = false;
        ElMessage({
          message: error.message || 'Login failed',
          type: 'error',
          duration: 5000
        });
      }
    },
  },
};
</script>

<style lang="scss">
/* 修复input背景与光标变色，见 vue-element-admin#927 */

$bg: #283443;
$light_gray: #fff;
$cursor: #fff;

@supports (-webkit-mask: none) and (not (cater-color: $cursor)) {
  .login-container .el-input__inner {
    color: $cursor;
  }
}

/* reset element-plus css */
.login-container {

  .el-form-item {
    border: 1px solid rgba(255, 255, 255, 0.1);
    background: rgba(0, 0, 0, 0.1);
    border-radius: 5px;
    color: #454545;

    &:focus-within {
      border-color: #79bbff;
      box-shadow: 0 0 0 1px #79bbff;
    }

    .el-form-item__content {
      display: flex;
      align-items: center;
    }
  }

  .el-input {
    display: inline-block;
    height: 47px;
    flex: 1;

    .el-input__wrapper {
      background: transparent;
      box-shadow: none !important;
      border-radius: 0px;
      padding: 0;
      height: 47px;
    }

    .el-input__inner {
      background: transparent;
      border: 0px;
      appearance: none;
      -webkit-appearance: none;
      border-radius: 0px;
      padding: 12px 5px 12px 15px;
      color: $light_gray;
      height: 47px;
      caret-color: $cursor;

      &:-webkit-autofill {
        box-shadow: 0 0 0px 1000px $bg inset !important;
        -webkit-text-fill-color: $cursor !important;
      }
    }
  }
}
</style>

<style lang="scss" scoped>
$bg: #2d3a4b;
$dark_gray: #b0bec5;
$light_gray: #eee;

.login-container {
  min-height: 100%;
  width: 100%;
  background-color: $bg;
  overflow: hidden;

  .login-form {
    position: relative;
    width: 520px;
    max-width: 100%;
    padding: 160px 35px 0;
    margin: 0 auto;
    overflow: hidden;
  }

  .auth-config-alert {
    margin-bottom: 20px;
  }

  /* Full-width buttons: outbid element-plus' adjacent-button margin. */
  .el-button.login-btn {
    width: 100%;
    margin: 0 0 24px;
  }

  /* The second method on the dark page: outlined, not another solid block. */
  .el-button.login-btn-ghost {
    --el-button-text-color: #fff;
    --el-button-bg-color: transparent;
    --el-button-border-color: rgba(255, 255, 255, 0.35);
    --el-button-hover-text-color: #fff;
    --el-button-hover-bg-color: rgba(255, 255, 255, 0.1);
    --el-button-hover-border-color: rgba(255, 255, 255, 0.6);
    --el-button-active-text-color: #fff;
    --el-button-active-border-color: rgba(255, 255, 255, 0.6);
  }

  .login-divider {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 24px;
    color: $dark_gray;

    &::before,
    &::after {
      content: "";
      flex: 1;
      height: 1px;
      background: rgba(255, 255, 255, 0.15);
    }
  }

  .tips {
    font-size: 14px;
    color: #fff;
    margin-bottom: 10px;

    span {
      &:first-of-type {
        margin-right: 16px;
      }
    }
  }

  .svg-container {
    padding: 6px 5px 6px 15px;
    color: $dark_gray;
    vertical-align: middle;
    width: 30px;
    display: inline-block;
  }

  .title-container {
    position: relative;

    .title {
      font-size: 26px;
      color: $light_gray;
      margin: 0px auto 40px auto;
      text-align: center;
      font-weight: bold;
    }
  }

  .show-pwd {
    position: absolute;
    right: 10px;
    top: 7px;
    padding: 0;
    border: 0;
    background: transparent;
    font-size: 16px;
    color: $dark_gray;
    cursor: pointer;
    user-select: none;

    &:focus-visible {
      outline: 2px solid #fff;
      outline-offset: 2px;
    }
  }
}
</style>
