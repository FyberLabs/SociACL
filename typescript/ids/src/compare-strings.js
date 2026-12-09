/** Compare UTF-16 code units for deterministic record and identifier ordering.
 * @param {string} left
 * @param {string} right
 */
export function compareStrings(left, right) {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}
