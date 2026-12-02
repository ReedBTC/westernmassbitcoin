/* ============================================================
   Playlist loading for the WMB Jukebox.

   Takes a musicL playlist feed (e.g. from BoostMeBuddy) and resolves
   each podcast:remoteItem to a playable track with its value block,
   by reading the song's own feed. An album feed URL also works: its
   items become the track list.

   Most feed hosts don't send CORS headers, so feeds are fetched
   through the site's /api/feed proxy (functions/api/feed.js).
   ============================================================ */

const PROXY = '/api/feed?url=';
const CONCURRENCY = 4;

const NS_TEST = {
  podcast: (ns) => /podcastindex|podcast-namespace/i.test(ns || ''),
  itunes: (ns) => /itunes\.com/i.test(ns || ''),
};

/** Direct children of el matching a qualified name like "podcast:value" or "guid". */
function kids(el, qname) {
  if (!el) return [];
  const i = qname.indexOf(':');
  const prefix = i < 0 ? null : qname.slice(0, i);
  const local = i < 0 ? qname : qname.slice(i + 1);
  return [...el.children].filter((c) => (prefix
    ? c.tagName === qname || (c.localName === local && NS_TEST[prefix]?.(c.namespaceURI))
    : c.localName === local && !c.prefix));
}
const kid = (el, q) => kids(el, q)[0] || null;
const txt = (el, q) => kid(el, q)?.textContent.trim() || null;

const feedCache = new Map();
export function fetchChannel(url) {
  if (!feedCache.has(url)) {
    feedCache.set(url, (async () => {
      const res = await fetch(PROXY + encodeURIComponent(url));
      const body = await res.text();
      if (!res.ok) throw new Error(body.slice(0, 120) || `HTTP ${res.status}`);
      const doc = new DOMParser().parseFromString(body, 'application/xml');
      if (doc.querySelector('parsererror')) throw new Error('feed is not valid XML');
      const ch = kid(doc.documentElement, 'channel');
      if (!ch) throw new Error('feed has no <channel>');
      return ch;
    })());
    feedCache.get(url).catch(() => feedCache.delete(url));   // let a later retry refetch
  }
  return feedCache.get(url);
}

function valueBlock(el) {
  for (const v of kids(el, 'podcast:value')) {
    if ((v.getAttribute('type') || '').toLowerCase() !== 'lightning') continue;
    const recips = kids(v, 'podcast:valueRecipient').map((r) => ({
      name: r.getAttribute('name') || '',
      type: (r.getAttribute('type') || '').toLowerCase(),
      address: (r.getAttribute('address') || '').trim(),
      split: Number(r.getAttribute('split') || 0),
      fee: (r.getAttribute('fee') || '').toLowerCase() === 'true',
      ...(r.getAttribute('customKey') ? { customKey: r.getAttribute('customKey') } : {}),
      ...(r.getAttribute('customValue') ? { customValue: r.getAttribute('customValue') } : {}),
    }));
    if (recips.length) return recips;
  }
  return null;
}

const image = (el) => kid(el, 'itunes:image')?.getAttribute('href') || txt(kid(el, 'image'), 'url');

function trackFromItem(feedUrl, ch, item, feedGuidHint) {
  const itemValue = valueBlock(item);
  return {
    title: txt(item, 'title'),
    artist: txt(item, 'itunes:author') || txt(ch, 'itunes:author') || txt(ch, 'title'),
    album: txt(ch, 'title'),
    art: image(item) || image(ch),
    audio: kid(item, 'enclosure')?.getAttribute('url') || null,
    duration: txt(item, 'itunes:duration'),
    feedUrl,
    feedGuid: txt(ch, 'podcast:guid') || feedGuidHint || null,
    itemGuid: txt(item, 'guid'),
    valueLevel: itemValue ? 'item' : 'channel',
    recipients: itemValue || valueBlock(ch) || [],
  };
}

async function mapLimit(list, n, fn) {
  const out = new Array(list.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => {
    while (next < list.length) { const i = next++; out[i] = await fn(list[i], i); }
  }));
  return out;
}

/**
 * Resolve a playlist (or album) feed into tracks.
 * Returns { title, tracks, problems } where problems are human-readable strings.
 */
export async function resolvePlaylist(url, onProgress = () => {}) {
  const ch = await fetchChannel(url);
  const title = txt(ch, 'title') || url;
  const remote = kids(ch, 'podcast:remoteItem').filter((r) => r.getAttribute('itemGuid'));
  const problems = [];

  let entries;
  if (remote.length) {
    entries = remote.map((r) => ({ feedUrl: r.getAttribute('feedUrl'), itemGuid: r.getAttribute('itemGuid'), feedGuid: r.getAttribute('feedGuid') }));
  } else {
    entries = kids(ch, 'item').map((it) => ({ feedUrl: url, itemGuid: txt(it, 'guid'), feedGuid: null }));
  }

  let done = 0;
  const resolved = await mapLimit(entries, CONCURRENCY, async (e, i) => {
    try {
      if (!e.feedUrl) throw new Error(`no feedUrl for item ${e.itemGuid}`);
      const songCh = await fetchChannel(e.feedUrl);
      const item = kids(songCh, 'item').find((it) => txt(it, 'guid') === e.itemGuid);
      if (!item) throw new Error(`song ${e.itemGuid} not found in ${e.feedUrl}`);
      const t = trackFromItem(e.feedUrl, songCh, item, e.feedGuid);
      if (!t.audio) throw new Error(`"${t.title}" has no audio file`);
      if (!t.recipients.length) problems.push(`"${t.title}" by ${t.artist} has no value block; its boosts will stay in the wallet`);
      return t;
    } catch (err) {
      problems.push(`#${i + 1} skipped: ${err.message}`);
      return null;
    } finally {
      onProgress(++done, entries.length);
    }
  });

  return { title, tracks: resolved.filter(Boolean), problems };
}
