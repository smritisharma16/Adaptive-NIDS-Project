/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        primary: {
          50: '#F0FDFA',
          100: '#CCFBF1',
          200: '#99F6E4',
          300: '#5EEAD4',
          400: '#2DD4BF',
          500: '#14B8A6',
          600: '#0D9488',
          700: '#0F766E',
          800: '#115E59',
          900: '#134E4A',
        },
        secondary: {
          50: '#EFF6FF',
          100: '#DBEAFE',
          200: '#BFDBFE',
          300: '#93C5FD',
          400: '#60A5FA',
          500: '#3B82F6',
          600: '#2563EB',
          700: '#1D4ED8',
          800: '#1E40AF',
          900: '#1E3A8A',
        },
        warning: {
          50: '#FFFBEB',
          100: '#FEF3C7',
          200: '#FDE68A',
          300: '#FCD34D',
          400: '#FBBF24',
          500: '#F59E0B',
          600: '#D97706',
          700: '#B45309',
          800: '#92400E',
          900: '#78350F',
        },
        danger: {
          50: '#FEF2F2',
          100: '#FEE2E2',
          200: '#FECACA',
          300: '#FCA5A5',
          400: '#F87171',
          500: '#EF4444',
          600: '#DC2626',
          700: '#B91C1C',
          800: '#991B1B',
          900: '#7F1D1D',
        },
        success: {
          50: '#F0FDF4',
          100: '#DCFCE7',
          200: '#BBF7D0',
          300: '#86EFAC',
          400: '#4ADE80',
          500: '#22C55E',
          600: '#16A34A',
          700: '#15803D',
          800: '#166534',
          900: '#14532D',
        },
        surface: {
          50: '#F7F9FC',
          100: '#FFFFFF',
          200: '#F1F5F9',
          300: '#E2E8F0',
          400: '#CBD5E1',
          // Dark theme surfaces
          50_dark: '#0F172A', // slate-900
          100_dark: '#1E293B', // slate-800
          200_dark: '#334155', // slate-700
          300_dark: '#475569', // slate-600
        },
        text: {
          primary: '#1E293B',
          secondary: '#475569',
          muted: '#94A3B8',
          // Dark theme text
          primary_dark: '#F1F5F9', // slate-100
          secondary_dark: '#CBD5E1', // slate-300
          muted_dark: '#94A3B8', // slate-400
        },
        border: {
          DEFAULT: '#CBD5E1',
          dark: '#334155',
        }
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      boxShadow: {
        'card': '0 1px 3px 0 rgb(0 0 0 / 0.1), 0 1px 2px -1px rgb(0 0 0 / 0.1)',
        'card-hover': '0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1)',
        'card-dark': '0 1px 3px 0 rgb(0 0 0 / 0.25), 0 1px 2px -1px rgb(0 0 0 / 0.2)',
        'card-hover-dark': '0 4px 6px -1px rgb(0 0 0 / 0.3), 0 2px 4px -2px rgb(0 0 0 / 0.25)',
      },
      borderRadius: {
        'card': '0.5rem',
      },
      fontSize: {
        // Main page headings: 25-28px
        'h1': ['1.625rem', { lineHeight: '1.3', fontWeight: '700' }], // 26px
        'h2': ['1.5rem', { lineHeight: '1.3', fontWeight: '600' }],   // 24px
        'h3': ['1.25rem', { lineHeight: '1.3', fontWeight: '600' }],  // 20px
        // Table content: 14px
        'table': ['0.875rem', { lineHeight: '1.5' }], // 14px
        // Secondary labels: 12-13px
        'xs': ['0.8125rem', { lineHeight: '1.4', fontWeight: '500' }], // 13px
      }
    },
  },
  plugins: [],
}