import { base } from '@konnectere/konnectere-eslint-config';

export default [
  ...base,
  { ignores: ['dist', 'coverage', 'playwright-report', 'test-results', 'templates'] },
];
