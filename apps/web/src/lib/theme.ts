/**
 * SAFER uses a single light theme. Chart colors are selected values for the light surface.
 * Severity is ORDINAL (critical → info), so it takes one red ramp with monotone lightness;
 * OWASP categories are one nominal series → the brand teal.
 */
export const CHART_THEME = {
  surface: '#ffffff',
  textPrimary: '#0f172a',
  textSecondary: '#475569',
  muted: '#898781',
  grid: '#e2ebe9',
  axis: '#c3d3d0',
  series1: '#0f766e',
  severity: {
    critical: '#7a1414',
    high: '#a82424',
    medium: '#d03b3b',
    low: '#e2706a',
    info: '#ec9a94',
  },
} as const;

export function useChartTheme() {
  return CHART_THEME;
}
