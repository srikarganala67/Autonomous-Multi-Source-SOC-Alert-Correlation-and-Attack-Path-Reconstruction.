/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        aegis: {
          bg: '#05070B',
          surface: '#0A0F18',
          panel: '#101722',
          panelHover: '#151E2C',
          blue: '#287BFF',
          cyan: '#00D6FF',
          red: '#FF4057',
          amber: '#F5B041',
          green: '#35D49A',
          text: '#F5F7FA',
          muted: '#929DAC',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};
