import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react-swc'  // This is the key — uses SWC for faster, more compatible JSX

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: true,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
      '/events': {
        target: 'http://localhost:8000',
        changeOrigin: true,
        ws: true,
      },
      '/health': 'http://localhost:8000',
      '/metrics': 'http://localhost:8000'
    },
  },
})
