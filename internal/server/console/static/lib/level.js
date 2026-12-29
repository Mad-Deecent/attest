// Levels: how sure attest must be that it is the right person. Displays
// engine band names (floor / presumed / confident / corroborated) alongside
// the 3-bar split-top level glyph and numeric threshold descriptions.

import { html, raw, cap } from './html.js';

/**
 * @typedef {{ name: string, minConfidence?: number, maxAgeSeconds?: number, minModalities?: number, coPresence?: string[], requiredModalities?: string[] }} Band
 * @typedef {{ key: string, name: string, glyph: number, desc: string, rank: number, spec: string }} Level
 */

/** The floor: no recognition needed. Its key is not a band name. */
export const ANYONE = '';

/**
 * Every level a policy can require, weakest first: floor, then its bands.
 * @param {Band[]} bands
 * @returns {Level[]}
 */
export function levels(bands) {
  const n = bands.length;
  return [
    { key: ANYONE, name: 'floor', glyph: 0, rank: 0, desc: 'No identification required', spec: 'anyone' },
    ...bands.map((b, i) => ({
      key: b.name,
      name: b.name,
      // The glyph has three steps; longer or shorter ladders spread over them.
      glyph: Math.min(3, Math.max(1, Math.round(((i + 1) * 3) / n))),
      rank: i + 1,
      desc: describe(b),
      spec: specLine(b),
    })),
  ];
}

/** @param {Level[]} all @param {string} key */
export function level(all, key) {
  return all.find((l) => l.key === key) || { key, name: key, glyph: 0, rank: -1, desc: 'Not a level this policy defines', spec: '' };
}

/** @param {number} s */
function duration(s) {
  if (s >= 3600 && s % 3600 === 0) return `${s / 3600}h`;
  if (s >= 60 && s % 60 === 0) return `${s / 60}m`;
  return `${s}s`;
}

/** Compact monospace threshold summary. @param {Band} b */
export function specLine(b) {
  const parts = [];
  if (b.minConfidence) parts.push(`p >= ${b.minConfidence.toFixed(2)}`);
  if (b.maxAgeSeconds) parts.push(`age <= ${duration(b.maxAgeSeconds)}`);
  if (b.minModalities && b.minModalities > 1) parts.push(`${b.minModalities}+ mod`);
  if (b.requiredModalities?.length) parts.push(`req ${b.requiredModalities.join('+')}`);
  return parts.join(' · ') || 'recognized';
}

/**
 * A band in plain technical words, from its numbers, so tuned thresholds read true.
 * @param {Band} b
 */
export function describe(b) {
  const parts = [];
  if (b.minConfidence) parts.push(`posterior >= ${+(b.minConfidence * 100).toFixed(2)}%`);
  else parts.push('recognized');
  if (b.minModalities && b.minModalities > 1) parts.push(`${b.minModalities}+ independent modalities`);
  if (b.requiredModalities?.length) parts.push(`requires ${b.requiredModalities.join(' + ')}`);
  if (b.maxAgeSeconds) parts.push(`within ${duration(b.maxAgeSeconds)}`);
  for (const role of b.coPresence || []) parts.push(`co-present ${cap(role)}`);
  return parts.join(' · ');
}

/** The level glyph: three ascending bars, the top split in two for 2-modality corroboration. */
export function ladder(/** @type {number} */ l, size = 14) {
  const bar = (/** @type {number} */ x, /** @type {number} */ y, /** @type {number} */ w, /** @type {boolean} */ on, extra = '') =>
    `<rect class="g${on ? ' on' : ''}${extra}" x="${x}" y="${y}" width="${w}" height="${13 - y}" rx="0.8"/>`;
  return raw(`<svg class="ladder" width="${Math.round((size * 16) / 14)}" height="${size}" viewBox="0 0 16 14" aria-hidden="true">${bar(0.5, 9, 3.4, l >= 1)}${bar(5.3, 5.5, 3.4, l >= 2)}${bar(10.1, 1.5, 2.1, l >= 3)}${bar(13.3, 1.5, 2.1, l >= 3, ' split-now')}<path class="r" d="M0 13.5h16"/></svg>`);
}

/** A level with its name beside it, always. @param {Level} l */
export function tag(l, extra = '') {
  return html`<span class="lv band-${l.key || 'floor'}" title="${l.desc}">${ladder(l.glyph)}<span>${l.name}${extra}</span></span>`;
}
