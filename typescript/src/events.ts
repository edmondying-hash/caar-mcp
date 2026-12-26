/**
 * Optional verification observability events.
 *
 * `onEvent` takes one object with an `event` key plus plain fields. Observer
 * exceptions are swallowed so a broken logger or alert sink cannot change a
 * verification decision.
 */

export type EventCallback = (event: Record<string, unknown>) => void;

export function emit(
  onEvent: EventCallback | null | undefined,
  event: string,
  fields: Record<string, unknown> = {},
): void {
  if (onEvent === null || onEvent === undefined) {
    return;
  }
  try {
    onEvent({ event, ...fields });
  } catch {
    // Observability must never break the verification path.
  }
}
