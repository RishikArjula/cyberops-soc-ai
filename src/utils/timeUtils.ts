/**
 * CyberOps SOC — Time & Timestamp Formatting Utility
 *
 * Requirements:
 * 1. User-facing application clocks and timestamps display in IST (Asia/Kolkata).
 * 2. Database timestamps strictly remain stored in UTC (ISO-8601 strings).
 * 3. Never double-convert timestamps.
 * 4. Clearly identify IST and UTC zones where appropriate.
 */

export const IST_TIMEZONE = 'Asia/Kolkata';

/**
 * Formats a timestamp into an IST time-only string with explicit timezone label.
 * Example: "07:41:20 PM IST"
 */
export function formatTimeIST(dateInput: string | Date | number = new Date()): string {
  const d = typeof dateInput === 'string' || typeof dateInput === 'number' ? new Date(dateInput) : dateInput;
  if (isNaN(d.getTime())) return '--:--:-- IST';

  try {
    const formatted = new Intl.DateTimeFormat('en-IN', {
      timeZone: IST_TIMEZONE,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: true,
    }).format(d);
    return `${formatted} IST`;
  } catch {
    return d.toTimeString().slice(0, 8) + ' IST';
  }
}

/**
 * Formats a timestamp into a full IST date and time string.
 * Example: "07 Nov 2026, 07:41 PM IST"
 */
export function formatDateTimeIST(dateInput: string | Date | number): string {
  const d = typeof dateInput === 'string' || typeof dateInput === 'number' ? new Date(dateInput) : dateInput;
  if (isNaN(d.getTime())) return 'Invalid Date';

  try {
    const formattedDate = new Intl.DateTimeFormat('en-IN', {
      timeZone: IST_TIMEZONE,
      day: '2-digit',
      month: 'short',
      year: 'numeric',
    }).format(d);

    const formattedTime = new Intl.DateTimeFormat('en-IN', {
      timeZone: IST_TIMEZONE,
      hour: '2-digit',
      minute: '2-digit',
      hour12: true,
    }).format(d);

    return `${formattedDate}, ${formattedTime} IST`;
  } catch {
    return d.toLocaleString() + ' IST';
  }
}

/**
 * Formats a timestamp into an IST date-only string.
 * Example: "07 Nov 2026"
 */
export function formatDateIST(dateInput: string | Date | number): string {
  const d = typeof dateInput === 'string' || typeof dateInput === 'number' ? new Date(dateInput) : dateInput;
  if (isNaN(d.getTime())) return 'Invalid Date';

  try {
    return new Intl.DateTimeFormat('en-IN', {
      timeZone: IST_TIMEZONE,
      day: '2-digit',
      month: 'short',
      year: 'numeric',
    }).format(d);
  } catch {
    return d.toLocaleDateString();
  }
}

/**
 * Returns a dual-string object containing both IST display string and UTC reference.
 */
export function getDualClockTime(now: Date = new Date()): { ist: string; utc: string } {
  return {
    ist: formatTimeIST(now),
    utc: now.toUTCString().slice(17, 25) + ' UTC',
  };
}
