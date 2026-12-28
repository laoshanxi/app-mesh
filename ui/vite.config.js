import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
// maintained fork of vite-plugin-svg-icons (same API); the original pulls a vulnerable svg-baker chain
import { createSvgIconsPlugin } from 'vite-plugin-svg-icons-ng'
import Components from 'unplugin-vue-components/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'
import path from 'path'

export default defineConfig({
  plugins: [
    vue(),
    Components({
      resolvers: [ElementPlusResolver()]
    }),
    createSvgIconsPlugin({
      iconDirs: [path.resolve(process.cwd(), 'src/icons/svg')],
      symbolId: 'icon-[name]'
    })
  ],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src')
    }
  },
  css: {
    preprocessorOptions: {
      scss: {
        api: 'modern-compiler'
      }
    }
  },
  server: {
    port: 9528,
    strictPort: true,
    open: true,
    proxy: {
      '/appmesh': {
        target: 'https://localhost:6060',
        secure: false
      },
      // Dex issuer path: same-origin proxy (Dex sends no CORS headers).
      '/auth': {
        target: 'http://127.0.0.1:6065',
        changeOrigin: true
      }
    }
  },
  build: {
    outDir: 'dist',
    assetsDir: 'static',
    sourcemap: false,
    chunkSizeWarningLimit: 1000,
    rollupOptions: {
      output: {
        manualChunks: {
          'vendor': ['vue', 'vue-router', 'pinia']
        }
      }
    }
  }
})
