// Cloudflare Pages Function: GET /api/feed?url=<https feed url>
// Fetches an RSS feed for the jukebox page (/jukebox/), which can't fetch most
// feed hosts directly because they don't send CORS headers. Only passes
// through responses that look like RSS, capped in size, cached for 5 minutes.

const MAX_BYTES = 5 * 1024 * 1024;

const reply = (status, body, extra = {}) =>
  new Response(body, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8', ...extra } });

export async function onRequestGet({ request }) {
  const target = new URL(request.url).searchParams.get('url');
  let url;
  try { url = new URL(target); } catch { return reply(400, 'missing or invalid url'); }
  if (url.protocol !== 'https:') return reply(400, 'only https feeds');

  let res;
  try {
    res = await fetch(url.toString(), {
      headers: { 'User-Agent': 'WMBJukebox/1.0 (+https://westernmassbitcoin.com)', Accept: 'application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.5' },
      redirect: 'follow',
      cf: { cacheTtl: 300, cacheEverything: true },
    });
  } catch (e) {
    return reply(502, `could not reach feed: ${e.message}`);
  }
  if (!res.ok) return reply(502, `feed returned HTTP ${res.status}`);
  if (Number(res.headers.get('content-length') || 0) > MAX_BYTES) return reply(413, 'feed too large');

  const body = await res.text();
  if (body.length > MAX_BYTES) return reply(413, 'feed too large');
  if (!/<rss[\s>]/i.test(body.slice(0, 5000))) return reply(415, 'not an RSS feed');

  return new Response(body, {
    headers: { 'Content-Type': 'application/xml; charset=utf-8', 'Cache-Control': 'public, max-age=300' },
  });
}
