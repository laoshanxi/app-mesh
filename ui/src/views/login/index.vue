<template>
  <div class="login-container">
    <el-form
      ref="loginForm" :model="loginForm" :rules="loginRules" class="login-form" auto-complete="on"
      label-position="left"
    >
      <div class="title-container">
        <h3 class="title">{{ loginForm.appName }} Login</h3>
      </div>

      <el-form-item v-if="passwordFlow" prop="UserName">
        <span class="svg-container">
          <svg-icon icon-class="user" />
        </span>
        <el-input
          ref="UserName" v-model="loginForm.UserName" placeholder="User name or email" name="UserName"
          type="text" tabindex="1" auto-complete="on"
        />
      </el-form-item>

      <el-alert
        v-if="authConfigError" type="error" :closable="false" show-icon class="auth-config-alert"
        title="Failed to load the authentication configuration"
      >
        <template #default>
          <span>Sign-in options may be incomplete — the service was unreachable.</span>
          <el-button size="small" text type="primary" :loading="authConfigLoading" @click="loadAuthConfig">
            Retry
          </el-button>
        </template>
      </el-alert>

      <el-form-item v-if="passwordFlow" prop="Password">
        <span class="svg-container">
          <svg-icon icon-class="password" />
        </span>
        <el-input
          :key="passwordType" ref="Password" v-model="loginForm.Password" :type="passwordType"
          placeholder="Password" name="Password" tabindex="2" auto-complete="on" @keyup.enter="handleLogin()"
        />
        <span class="show-pwd" @click="showPwd">
          <svg-icon :icon-class="passwordType === 'Password' ? 'eye' : 'eye-open'" />
        </span>
      </el-form-item>

      <el-button
        v-if="passwordFlow" :loading="loading" type="primary" tabindex="3" class="login-btn"
        @click.prevent="handleLogin()"
      >
        Sign in
      </el-button>

      <div v-if="passwordFlow" class="login-divider">or</div>

      <el-button
        :loading="loading" :type="passwordFlow ? 'default' : 'primary'" tabindex="4"
        class="login-btn" :class="{ 'login-btn-ghost': passwordFlow }" @click.prevent="providerLogin()"
      >
        Sign in with SSO
      </el-button>
    </el-form>
  </div>
</template>

<script>
import { validUsername } from "@/utils/validate";
import { ElMessage } from "element-plus";
import { getAuthConfig, startAuthorizationLogin, completeAuthorizationWithCode, webRedirectUri } from "@/utils/oidc";

export default {
  name: "Login",
  data() {
    const validateUsername = (rule, value, callback) => {
      if (!validUsername(value)) {
        callback(new Error("Please enter the correct user name"));
      } else {
        callback();
      }
    };
    const validatePassword = (rule, value, callback) => {
      if (value.length < 5) {
        callback(new Error("The Password can not be less than 5 digits"));
      } else {
        callback();
      }
    };
    return {
      loginForm: {
        appName: window.VUE_APP_TITLE || "App Mesh",
        UserName: "",
        Password: "",
      },
      loginRules: {
        UserName: [
          { required: true, trigger: "blur", validator: validateUsername },
        ],
        Password: [
          { required: true, trigger: "blur", validator: validatePassword },
        ],
      },
      loading: false,
      passwordType: "Password",
      redirect: undefined,
      // auth/config advertises "password" only in builtin mode; else only the SSO redirect works.
      passwordFlow: false,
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
      getAuthConfig().then((cfg) => {
        this.passwordFlow = (cfg?.flows || []).includes("password");
        this.authConfigError = false;
      }).catch(() => {
        this.authConfigError = true;
      }).finally(() => {
        this.authConfigLoading = false;
      });
    },

    showPwd() {
      this.passwordType = this.passwordType === "Password" ? "" : "Password";
      this.$nextTick(() => this.$refs.Password.focus());
    },

    /** Password-grant login; forwarding is cleared so auth happens on the local node. */
    async handleLogin() {
      this.loading = true;
      const originalForwarding = this.$store.getters.forwarding;
      try {
        const valid = await this.$refs.loginForm.validate();
        if (!valid) {
          console.warn("Form validation failed");
          return;
        }
        await this.$store.dispatch("settings/changeSetting", {
          key: "forwarding",
          value: null
        });
        await this.$store.dispatch("user/login", this.loginForm);

        await this.restoreForwarding(originalForwarding);
        this.$router.push({ path: this.redirect || "/" });
      } catch (error) {
        ElMessage({
          message: error.message || 'Login failed',
          type: 'error',
          duration: 5000
        });
        await this.restoreForwarding(originalForwarding);
      } finally {
        this.loading = false;
      }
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
        await this.$store.dispatch("user/handleLoginSuccess");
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

    async restoreForwarding(originalForwarding) {
      await this.$store.dispatch("settings/changeSetting", {
        key: "forwarding",
        value: originalForwarding
      });
    }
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
$dark_gray: #889aa4;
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
    font-size: 16px;
    color: $dark_gray;
    cursor: pointer;
    user-select: none;
  }
}
</style>
