module.exports = {
  testEnvironment: 'node',
  testMatch: ['**/__tests__/**/*.test.js'],
  coveragePathIgnorePatterns: ['/node_modules/', '/coverage/'],
  collectCoverageFrom: [
    'src/**/*.js',
    '!src/__tests__/**',
    '!src/**/*.d.ts'
  ],
  verbose: true,
  maxWorkers: 1,
  detectOpenHandles: true,
  forceExit: true
};
