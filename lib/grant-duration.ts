/** Durations the blanket-access card offers, plus whatever the agent requested. */
const GRANT_HOUR_CHOICES = [1, 4, 8, 12, 24];

/** The hours the card starts on: the requested duration, clamped to (0, maxHours]. */
export function initialGrantHours(requested: unknown, maxHours: number): number {
  const hours = Number(requested);
  return Number.isFinite(hours) && hours > 0 ? Math.min(hours, maxHours) : maxHours;
}

/** Options shown on the card, ascending: the standard ones up to the requested duration, and the requested one itself. */
export function grantHourOptions(requested: number): number[] {
  return [...new Set([...GRANT_HOUR_CHOICES.filter((h) => h < requested), requested])].sort((a, b) => a - b);
}
