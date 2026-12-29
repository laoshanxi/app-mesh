import router, { constantRoutes } from "./router";
import { useAppStore } from "@/store/app";
import { useUserStore } from "@/store/user";
import { ElMessage } from "element-plus";
import * as progress from "@/utils/progress";
import getPageTitle from "@/utils/get-page-title";
import { completeAuthorizationLogin } from "@/utils/oidc";
import { checkPermission, filterRoutes, firstMenuPath } from "@/utils/permission";


const finishLoading = (immediate = false) => {
  progress.done();

  if (immediate) {
    useAppStore().setLoading(false);
    return;
  }

  setTimeout(() => {
    useAppStore().setLoading(false);
  }, 300);
};

const handleRouterError = (error, type = "error") => {
  console.error(`Router ${type}:`, error);

  if (error?.message) {
    ElMessage.error(error.message);
  }

  finishLoading(true);
};

router.beforeEach(async (to, from, next) => {
  if (window.location.search.includes("code=")) {
    let result;
    try {
      result = await completeAuthorizationLogin();
    } catch (error) {
      console.error("Authorization callback failed:", error);
      ElMessage.error(error?.message || "Login failed");
      next("/login");
      return;
    }
    if (result === "relayed") return;
  }

  progress.start();
  useAppStore().setLoading(true);

  document.title = getPageTitle(to.meta?.title);

  const userStore = useUserStore();

  if (to.path === "/login") {
    if (userStore.name) {
      next({ path: "/" });
    } else {
      next();
    }
    return;
  }

  if (!userStore.name) {
    try {
      await userStore.getInfo();
      next({ ...to, replace: true });
    } catch {
      await userStore.logout();
      next(`/login?redirect=${encodeURIComponent(to.fullPath)}`);
    }
    return;
  }

  if (!userStore.validated) {
    try {
      await userStore.getInfo();
    } catch {
      await userStore.logout();
      next(`/login?redirect=${encodeURIComponent(to.fullPath)}`);
      return;
    }
  }

  if (
    to.meta?.roles &&
    !checkPermission(userStore.permissions, to.meta.roles)
  ) {
    if (from.path === "/" && to.path === "/applications/index") {
      const fallback = firstMenuPath(filterRoutes(constantRoutes));
      next(fallback && fallback !== to.path ? { path: fallback, replace: true } : { path: "/401", replace: true });
      return;
    }
    ElMessage.error("You do not have permission to access this page");
    next({ path: "/401", replace: true });
    return;
  }

  next();
});

router.afterEach(() => {
  finishLoading(true);
});

router.onError((error) => {
  handleRouterError(error);
  finishLoading(true);
});
