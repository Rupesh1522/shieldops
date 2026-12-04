/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['./app/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        deep: '#0c1a21',
        panel: '#132630',
        edge: '#1f3a47',
        mist: '#8fb0bd',
        sea: '#4fd1c5',
        coral: '#ff6b5b',
        amber: '#f2b84b',
      },
      fontFamily: { sans: ['ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'] },
    },
  },
  plugins: [],
};
