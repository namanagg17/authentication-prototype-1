/** Draws a token's fingerprint as a key: eight base64url characters become eight cuts in the blade. */
export const KEY_VIEW_BOX = '0 0 200 56';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const CUTS = 8;
const FIRST_CUT_X = 68;
const CUT_SPACING = 15;
const CUT_HALF_WIDTH = 4;
const BLADE_BOTTOM = 42;
const DEEPEST_CUT = 15;

export function keyPath(fingerprint) {
  const cuts = [...fingerprint.slice(0, CUTS)].map((character, index) => {
    const x = FIRST_CUT_X + index * CUT_SPACING;
    const y = BLADE_BOTTOM - Math.round((ALPHABET.indexOf(character) / (ALPHABET.length - 1)) * DEEPEST_CUT);
    return `L${x + CUT_HALF_WIDTH} ${y}L${x - CUT_HALF_WIDTH} ${y}`;
  });
  const bow = 'M48.8 16H186L195 25L186 42';
  const hole = 'M11 28a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0z';
  return `${bow}${cuts.reverse().join('')}L56 42H47.5A24 24 0 1 1 48.8 16Z${hole}`;
}
