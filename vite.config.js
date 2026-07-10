import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// 仪表盘独立 dev server，前端直连后端 WebSocket（18889），不经 Vite 代理
export default defineConfig({
  plugins: [react()],
  root: 'dashboard',
  server: {
    port: 5173,
    strictPort: true
  },
  build: {
    outDir: '../dist'
  }
})