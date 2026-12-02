/* ============================================================
   WMB Jukebox: V4V music for the projector at the meetup.

   One static QR (the wmbmusic@getalby.com lightning address).
   This page holds an NWC connection to that isolated Alby Hub
   sub-wallet. Every incoming payment is credited to the track
   that was playing when it settled, and that track's value-block
   splits are paid out from the sub-wallet. Optionally, each one
   is published to Nostr as a NIP-73 boost signed by the WMB npub.

   Setup (the opening screen) takes three things, all required:
   the playlist feed URL (e.g. BoostMeBuddy), the wmbmusic NWC
   string and the WMB nsec. They are kept in this browser's
   localStorage only. The only server piece is /api/feed, a feed
   fetcher for hosts without CORS (functions/api/feed.js).
   ============================================================ */

import {
  SimplePool,
  finalizeEvent,
  getPublicKey,
  nip04,
  nip19,
} from 'https://esm.sh/nostr-tools@2.7.2';
import * as nip44 from 'https://esm.sh/nostr-tools@2.7.2/nip44';
import qrcode from 'https://esm.sh/qrcode-generator@1.4.4';
import { resolvePlaylist } from './feeds.js';

// ---------------- config ----------------
const LN_ADDRESS = 'wmbmusic@getalby.com';
// bech32 LNURL of https://getalby.com/.well-known/lnurlp/wmbmusic (widest wallet support)
const LNURL = 'LNURL1DP68GURN8GHJ7EM9W3SKCCNE9E3K7MF09EMK2MRV944KUMMHDCHKCMN4WFK8QTMHD43X6ATND93SU48HKK';
const WMB_NPUB = 'npub1ynn5qnnc95qaqjejrtyazfdgutlxvme3djywe6s9wg76k68s37sqsl2qfd';
const WMB_PUBKEY = nip19.decode(WMB_NPUB).data;
const SENDER_NAME = 'Western Mass Bitcoin Meetup';
const APP_NAME = 'WMB Jukebox';
const BOOST_TAGLINE = 'Boosted at the Western Mass Bitcoin Meetup';
// OnlyBoosts' own publish set plus the WMB outbox relays that accept writes.
const BOOST_RELAYS = [
  'wss://nos.lol', 'wss://relay.ditto.pub', 'wss://relay.mostr.pub',
  'wss://relay.primal.net', 'wss://relay.fountain.fm', 'wss://chadf.nostr1.com',
  'wss://podtards.com', 'wss://relay.wavlake.com', 'wss://nostr.bitcoiner.social',
];
const GRACE_MS = 30_000;        // a payment in the first 30 s of a song credits the previous song
const FEE_RESERVE = 0.02;       // 2% kept back to cover routing fees (several music nodes cost ~1 sat per payment)
const POLL_MS = 20_000;         // list_transactions fallback in case a notification is missed
const LOOKBACK_SEC = 48 * 3600;  // older unpaid payments show in the operator panel for this long

// ---------------- storage ----------------
const store = {
  get(k, d = null) { try { const v = localStorage.getItem('jb.' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('jb.' + k, JSON.stringify(v)); } catch {} },
  del(k) { try { localStorage.removeItem('jb.' + k); } catch {} },
};

// ---------------- helpers ----------------
const $ = (s) => document.querySelector(s);
const hexToBytes = (h) => Uint8Array.from(h.match(/.{2}/g).map((b) => parseInt(b, 16)));
const toHex = (s) => Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, '0')).join('');
const fmt = (n) => Number(n).toLocaleString('en-US');
const nowSec = () => Math.floor(Date.now() / 1000);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function log(msg, cls = '') {
  const li = document.createElement('li');
  li.className = cls;
  li.textContent = `${new Date().toLocaleTimeString()}  ${msg}`;
  $('#oplog').prepend(li);
  console.log('[jukebox]', msg);
}

// ============================================================
// NWC client (NIP-47)
// ============================================================
class NWC {
  constructor(uri) {
    const u = new URL(uri.trim().replace(/^nostr\+walletconnect:\/\//, 'http://'));
    this.wallet = u.hostname;
    this.relays = u.searchParams.getAll('relay');
    this.sk = hexToBytes(u.searchParams.get('secret'));
    this.pk = getPublicKey(this.sk);
    this.ck = nip44.v2.utils.getConversationKey(this.sk, this.wallet);
    this.pool = new SimplePool();
    if (!this.wallet || !this.relays.length) throw new Error('not a valid NWC connection string');
  }

  async decrypt(ev) {
    try { return JSON.parse(nip44.v2.decrypt(ev.content, this.ck)); }
    catch { return JSON.parse(await nip04.decrypt(this.sk, this.wallet, ev.content)); }
  }

  request(method, params = {}, timeoutMs = 45_000) {
    return new Promise((resolve, reject) => {
      const ev = finalizeEvent({
        kind: 23194,
        created_at: nowSec(),
        tags: [['p', this.wallet], ['encryption', 'nip44_v2']],
        content: nip44.v2.encrypt(JSON.stringify({ method, params }), this.ck),
      }, this.sk);
      let done = false;
      const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); sub.close(); fn(v); };
      const sub = this.pool.subscribeMany(this.relays, [{ kinds: [23195], authors: [this.wallet], '#e': [ev.id] }], {
        onevent: async (resp) => {
          try {
            const body = await this.decrypt(resp);
            if (body.error) finish(reject, new Error(`${body.error.code}: ${body.error.message}`));
            else finish(resolve, body.result);
          } catch (e) { finish(reject, e); }
        },
      });
      const timer = setTimeout(() => finish(reject, new Error(`${method} timed out`)), timeoutMs);
      Promise.any(this.pool.publish(this.relays, ev)).catch(() => finish(reject, new Error('NWC relay unreachable')));
    });
  }

  subscribeNotifications(onNotification) {
    const open = () => {
      this.notifSub = this.pool.subscribeMany(this.relays,
        [{ kinds: [23196, 23197], authors: [this.wallet], '#p': [this.pk], since: nowSec() - 60 }], {
          onevent: async (ev) => {
            try { onNotification(await this.decrypt(ev)); } catch (e) { console.warn('bad notification', e); }
          },
          onclose: () => { setStatus('wallet', 'warn', 'reconnecting'); setTimeout(open, 3000); },
          oneose: () => { if (connectedAt) setStatus('wallet', 'ok', 'connected'); },
        });
    };
    open();
  }
}

// ============================================================
// Playlist and playback
// ============================================================
let tracks = [];
let idx = store.get('idx', 0);
const history = [];            // [{idx, at}] when each track started playing
const audio = $('#audio');

/** Load the playlist feed; falls back to the last good copy of the same feed if it can't be fetched. */
async function loadPlaylist(url) {
  const status = (msg, cls) => { const el = $('#setup-playlist-status'); el.textContent = msg; el.className = cls || ''; };
  status('Loading…');
  $('#setup-playlist-problems').innerHTML = '';
  let result;
  try {
    result = await resolvePlaylist(url, (n, total) => status(`Loading songs ${n}/${total}…`));
    if (!result.tracks.length) throw new Error('no playable songs found in that feed');
    store.set('playlistCache', { url, ...result, at: Date.now() });
  } catch (e) {
    const cache = store.get('playlistCache');
    if (cache?.url !== url) { status(`✗ ${e.message}`, 'bad'); log(`playlist error: ${e.message}`, 'err'); playlistOk = false; updateStart(); return; }
    result = cache;
    result.problems = [`Couldn't refresh the feed (${e.message}); using the copy loaded ${new Date(cache.at).toLocaleString()}.`, ...(cache.problems || [])];
  }
  if (store.get('playlistUrl') !== url) { idx = 0; store.set('idx', 0); }
  store.set('playlistUrl', url);
  tracks = result.tracks;
  if (idx >= tracks.length) idx = 0;
  playlistOk = true;
  status(`✓ ${result.title}: ${tracks.length} songs`, 'good');
  $('#setup-playlist-problems').innerHTML = result.problems.map((p) => `<li>${esc(p)}</li>`).join('');
  $('#pl-title').textContent = `${result.title} (${tracks.length} songs)`;
  log(`playlist loaded: ${result.title}, ${tracks.length} songs${result.problems.length ? `, ${result.problems.length} warnings` : ''}`, 'ok');
  for (const p of result.problems) log(`  ${p}`, 'err');
  render();
  renderUnpaid();
  updateStart();
}

function play(i) {
  if (!tracks.length) return;
  idx = (i + tracks.length) % tracks.length;
  store.set('idx', idx);
  const t = tracks[idx];
  audio.src = t.audio;
  audio.play().catch((e) => log(`playback blocked: ${e.message}`, 'err'));
  render();
  const n = tracks[(idx + 1) % tracks.length];
  const pre = new Audio(); pre.preload = 'auto'; pre.src = n.audio;  // warm the next file
}

audio.addEventListener('playing', () => {
  if (!history.length || history[history.length - 1].idx !== idx) history.push({ idx, at: Date.now() });
});
audio.addEventListener('ended', () => play(idx + 1));
const PLAY_ICON = 'M7 4v16l13-8z';
const PAUSE_ICON = 'M6 4h4v16H6zM14 4h4v16h-4z';
const syncPlayIcon = () => $('#c-play-icon').setAttribute('d', audio.paused ? PLAY_ICON : PAUSE_ICON);
audio.addEventListener('play', syncPlayIcon);
audio.addEventListener('pause', syncPlayIcon);
audio.addEventListener('error', () => { log(`could not load "${tracks[idx]?.title}", skipping`, 'err'); setTimeout(() => play(idx + 1), 1500); });
audio.addEventListener('timeupdate', () => {
  if (audio.duration) $('#progress').style.width = `${(audio.currentTime / audio.duration) * 100}%`;
});

/** The track a payment settled at time ms should be credited to. */
function trackAt(ms) {
  if (!history.length) return tracks[idx];
  let h = history.length - 1;
  while (h > 0 && history[h].at > ms) h--;
  if (h > 0 && ms - history[h].at < GRACE_MS) h--;
  return tracks[history[h].idx];
}

function render() {
  const t = tracks[idx];
  if (!t) return;
  const n = tracks[(idx + 1) % tracks.length];
  $('#art').src = t.art || '';
  $('#bg').style.backgroundImage = t.art ? `url("${t.art}")` : 'none';
  $('#title').textContent = t.title;
  $('#artist').textContent = t.artist;
  $('#album').textContent = t.album && t.album !== t.title ? t.album : '';
  $('#next').textContent = n && n !== t ? `Up next: ${n.title} by ${n.artist}` : '';
  $('#splits').textContent = t.recipients.length
    ? t.recipients.filter((r) => !r.fee).map((r) => r.name).join(' · ')
    : 'This track has no value block';
}

// ============================================================
// Splits and payouts
// ============================================================
/** msat amount per recipient: fee recipients take their % first, the rest split by shares. */
function computeSplits(recipients, totalMsat) {
  const fees = recipients.filter((r) => r.fee);
  const shares = recipients.filter((r) => !r.fee && r.split > 0);
  const out = [];
  let rest = totalMsat;
  for (const r of fees) {
    const amt = Math.floor((totalMsat * r.split) / 100);
    rest -= amt;
    out.push({ r, msat: amt });
  }
  const sum = shares.reduce((a, r) => a + r.split, 0);
  for (const r of shares) out.push({ r, msat: Math.floor((rest * r.split) / sum) });
  // whole sats only; anything under 1 sat stays in the wallet
  return out.map((p) => ({ ...p, msat: Math.floor(p.msat / 1000) * 1000 })).filter((p) => p.msat >= 1000);
}

function boostagram(t, r, msat, totalMsat, pay) {
  return {
    podcast: t.album, feedID: undefined, guid: t.feedGuid, url: t.feedUrl,
    episode: t.title, episode_guid: t.itemGuid, action: 'boost',
    app_name: APP_NAME, sender_name: pay.sender || SENDER_NAME,
    message: pay.comment || undefined, name: r.name,
    value_msat: msat, value_msat_total: totalMsat,
  };
}

async function payOne(t, { r, msat }, totalMsat, pay) {
  if (r.type === 'node') {
    const tlv = [{ type: 7629169, value: toHex(JSON.stringify(boostagram(t, r, msat, totalMsat, pay))) }];
    if (r.customKey) tlv.push({ type: Number(r.customKey), value: toHex(r.customValue || '') });
    await nwc.request('pay_keysend', { amount: msat, pubkey: r.address, tlv_records: tlv });
    return;
  }
  if (r.type === 'lnaddress') {
    const [name, host] = r.address.split('@');
    const meta = await (await fetch(`https://${host}/.well-known/lnurlp/${name}`)).json();
    if (!meta.callback) throw new Error('lightning address has no callback');
    if (msat < meta.minSendable) throw new Error(`below their minimum (${meta.minSendable / 1000} sats)`);
    const cb = new URL(meta.callback);
    cb.searchParams.set('amount', msat);
    if (meta.commentAllowed) cb.searchParams.set('comment', `${APP_NAME}: ${t.title}`.slice(0, meta.commentAllowed));
    const inv = await (await fetch(cb)).json();
    if (!inv.pr) throw new Error(inv.reason || inv.message || 'no invoice returned');
    await nwc.request('pay_invoice', { invoice: inv.pr });
    return;
  }
  throw new Error(`unsupported recipient type "${r.type}"`);
}

const processed = new Set(store.get('processed', []));
const payouts = store.get('payouts', []);

/** Pull the attendee's message and name out of an Alby Hub transaction, if present. */
function payerInfo(tx) {
  const m = tx.metadata || {};
  let comment = m.comment || null;
  let sender = m.payer_data?.name || null;
  const zap = m.nostr;
  if (!comment && zap) {
    try { comment = (typeof zap === 'string' ? JSON.parse(zap) : zap).content || null; } catch {}
  }
  return { comment: comment?.trim() || null, sender };
}

/**
 * Payments that settle while this page is connected are paid out automatically.
 * Anything older (page closed, wallet not connected yet, a fee top-up) goes to the
 * "Unpaid payments" list in the operator panel to be paid to a chosen song or ignored.
 */
const unpaid = new Map();

async function handleIncoming(tx, source, chosenTrack = null) {
  const hash = tx.payment_hash;
  if (!hash || processed.has(hash)) return;
  const settledMs = (tx.settled_at || nowSec()) * 1000;
  if (!chosenTrack && (connectedAt === null || settledMs < connectedAt || !tracks.length)) {
    if (!unpaid.has(hash)) { unpaid.set(hash, tx); renderUnpaid(); }
    return;
  }
  processed.add(hash);                                  // mark first so the poller and notifier can't both pay
  store.set('processed', [...processed].slice(-500));
  unpaid.delete(hash); renderUnpaid();

  const t = chosenTrack || trackAt(settledMs);
  const totalMsat = tx.amount;
  const pay = payerInfo(tx);
  const plan = computeSplits(t.recipients, Math.floor(totalMsat * (1 - FEE_RESERVE)));
  log(`${fmt(totalMsat / 1000)} sats in (${source}) for "${t.title}"${pay.comment ? `: "${pay.comment}"` : ''}`);
  celebrate(t, totalMsat / 1000, pay.comment);

  const results = await Promise.all(plan.map(async (p) => {
    try { await payOne(t, p, totalMsat, pay); return { name: p.r.name, sats: p.msat / 1000, ok: true }; }
    catch (e) { return { name: p.r.name, sats: p.msat / 1000, ok: false, error: e.message }; }
  }));
  for (const r of results) log(`  ${r.ok ? 'paid' : 'FAILED'} ${fmt(r.sats)} sats to ${r.name}${r.ok ? '' : `: ${r.error}`}`, r.ok ? 'ok' : 'err');
  if (!plan.length) log('  nothing paid out (no value block, or amount too small)', 'err');

  let boost = null;
  if (store.get('boostsOn', false)) boost = await publishBoost(t, totalMsat, pay.comment, results);

  payouts.unshift({ at: settledMs, hash, sats: totalMsat / 1000, title: t.title, artist: t.artist, comment: pay.comment, results, boost });
  store.set('payouts', payouts.slice(0, 300));
  renderPayouts();
  refreshBalance();
}

// ============================================================
// Nostr boosts (NIP-73), signed by the WMB npub
// ============================================================
const boostPool = new SimplePool();

/** The WMB signer, from the nsec entered at setup (checked to be the WMB npub). */
function wmbSecretKey(nsec = store.get('nsec')) {
  try {
    const sk = nip19.decode(nsec).data;
    return getPublicKey(sk) === WMB_PUBKEY ? sk : null;
  } catch { return null; }
}
async function signer() {
  const sk = wmbSecretKey();
  return sk ? async (ev) => finalizeEvent(ev, sk) : null;
}

/** BoostMeBuddy song page. The ?podcast= form is what BMB itself uses, and OnlyBoosts hides it as a listen link. */
const bmbLink = (t) => `https://www.boostmebuddy.com/?podcast=${encodeURIComponent(t.feedGuid)}&episode=${encodeURIComponent(t.itemGuid)}`;

/**
 * Note layout (checked with OnlyBoosts' display code; OB shows the comment, amount and tagline lines):
 *   <attendee comment>            (only if they left one)
 *
 *   ⚡ 1,000 sats • Song by Artist
 *   Boosted at the Western Mass Bitcoin Meetup
 *   https://www.boostmebuddy.com/?podcast=…&episode=…
 * The figure matches the amount tag. If some splits failed, both state only what actually reached the artists.
 */
async function publishBoost(t, totalMsat, comment, results = []) {
  if (!t.feedGuid || !t.itemGuid) { log('  boost skipped: track has no feed/item GUID', 'err'); return null; }
  const failed = results.filter((r) => !r.ok).length;
  const landedMsat = failed ? results.filter((r) => r.ok).reduce((a, r) => a + r.sats * 1000, 0) : totalMsat;
  if (!landedMsat) { log('  boost skipped: nothing reached the artists', 'err'); return null; }
  const sign = await signer();
  if (!sign) { log('  boost skipped: no WMB key available', 'err'); return null; }
  const link = bmbLink(t);
  const lines = [
    ...(comment ? [comment, ''] : []),
    `⚡ ${fmt(Math.round(landedMsat / 1000))} sats • ${t.title} by ${t.artist}`,
    BOOST_TAGLINE,
    link,
  ];
  const ev = await sign({
    kind: 1,
    created_at: nowSec(),
    content: lines.join('\n'),
    tags: [
      ['i', `podcast:guid:${t.feedGuid}`, t.feedUrl], ['k', 'podcast:guid'],
      ['i', `podcast:item:guid:${t.itemGuid}`], ['k', 'podcast:item:guid'],
      ['r', link],
      ['amount', String(landedMsat)],
      ['t', 'boostagram'], ['t', 'value4value'],
      ['client', APP_NAME],
    ],
  });
  const res = await Promise.allSettled(boostPool.publish(BOOST_RELAYS, ev));
  const okCount = res.filter((r) => r.status === 'fulfilled').length;
  log(`  boost ${ev.id.slice(0, 8)} accepted by ${okCount}/${BOOST_RELAYS.length} relays`, okCount ? 'ok' : 'err');
  return { id: ev.id, relays: okCount };
}

// ============================================================
// Screen effects and operator panel
// ============================================================
function celebrate(t, sats, comment) {
  const el = $('#boost');
  el.querySelector('.amt').textContent = `⚡ ${fmt(sats)} sats`;
  el.querySelector('.for').textContent = `for ${t.title}`;
  el.querySelector('.msg').textContent = comment || '';
  el.classList.remove('show'); void el.offsetWidth; el.classList.add('show');
  const li = document.createElement('li');
  li.textContent = `⚡ ${fmt(sats)} · ${t.title}${comment ? ` · “${comment}”` : ''}`;
  $('#ticker').prepend(li);
  while ($('#ticker').children.length > 4) $('#ticker').lastChild.remove();
}

function setStatus(which, level, text) {
  const el = $(`#st-${which}`);
  if (el) { el.className = `dot ${level}`; el.title = `${which}: ${text}`; }
  const t = $(`#st-${which}-text`);
  if (t) t.textContent = text;
  if (which === 'wallet') {
    // Loud on the start screen and in the corner, so nobody starts the night with payouts off.
    const bad = level !== 'ok';
    for (const id of ['#wallet-warn', '#start-wallet']) {
      const w = $(id);
      if (w) { w.textContent = bad ? `⚠ Wallet ${text}. Boosts will NOT be paid out.` : '✓ Wallet connected. Boosts are paid out automatically.'; w.className = bad ? 'bad' : 'good'; }
    }
    walletOk = level === 'ok';
    updateStart();
  }
}

function renderPayouts() {
  const total = payouts.reduce((a, p) => a + p.sats, 0);
  $('#totals').textContent = `${payouts.length} ${payouts.length === 1 ? "boost" : "boosts"}, ${fmt(total)} sats`;
  $('#payouts').innerHTML = payouts.slice(0, 50).map((p) => `
    <tr><td>${new Date(p.at).toLocaleTimeString()}</td><td>${fmt(p.sats)}</td>
    <td>${esc(p.title)}<div class="sub">${esc(p.comment || '')}</div></td>
    <td>${p.results.map((r) => `<div class="${r.ok ? 'ok' : 'err'}">${r.ok ? '✓' : '✗'} ${fmt(r.sats)} ${esc(r.name)}${r.ok ? '' : ` (${esc(r.error)})`}</div>`).join('') || '<div class="err">none</div>'}</td>
    <td>${p.boost ? `${p.boost.relays} relays` : '-'}</td></tr>`).join('');
}

async function refreshBalance() {
  if (!nwc) return;
  try { const b = await nwc.request('get_balance'); $('#balance').textContent = `${fmt(Math.floor(b.balance / 1000))} sats`; }
  catch (e) { $('#balance').textContent = `? (${e.message})`; }
}

function drawQR() {
  // All-uppercase content lets the QR use alphanumeric mode: fewer, larger modules, easier to scan off a dim screen.
  const qr = qrcode(0, 'M');
  qr.addData(`LIGHTNING:${LNURL}`, 'Alphanumeric');
  qr.make();
  $('#qr').innerHTML = qr.createSvgTag({ cellSize: 8, margin: 0, scalable: true });
}

// ============================================================
// Wiring
// ============================================================
let nwc = null;
let connectedAt = null;   // payments settling after this are paid out automatically

function renderUnpaid() {
  const rows = [...unpaid.values()].sort((a, b) => b.settled_at - a.settled_at);
  $('#unpaid-section').hidden = rows.length === 0;
  const options = tracks.map((t, i) => `<option value="${i}"${i === idx ? ' selected' : ''}>${esc(t.artist)} – ${esc(t.title)}</option>`).join('');
  $('#unpaid').innerHTML = rows.map((tx) => `
    <tr data-hash="${esc(tx.payment_hash)}"><td>${new Date(tx.settled_at * 1000).toLocaleString()}</td><td>${fmt(tx.amount / 1000)}</td>
    <td><select>${options}</select></td>
    <td><button class="pay-out">Pay out</button> <button class="ghost ignore">Ignore</button></td></tr>`).join('');
}

$('#unpaid').addEventListener('click', (e) => {
  const row = e.target.closest('tr');
  const tx = row && unpaid.get(row.dataset.hash);
  if (!tx) return;
  if (e.target.matches('.pay-out')) {
    const t = tracks[+row.querySelector('select').value];
    if (!nwc) return alert('Connect the wallet first.');
    if (!confirm(`Pay ${fmt(tx.amount / 1000)} sats out to "${t.title}" by ${t.artist}?`)) return;
    handleIncoming(tx, 'manual', t);
  } else if (e.target.matches('.ignore')) {
    if (!confirm(`Ignore this ${fmt(tx.amount / 1000)} sat payment? It stays in the wallet.`)) return;
    processed.add(tx.payment_hash); store.set('processed', [...processed].slice(-500));
    unpaid.delete(tx.payment_hash); renderUnpaid();
    log(`ignored ${fmt(tx.amount / 1000)} sats from ${new Date(tx.settled_at * 1000).toLocaleTimeString()} (kept in wallet)`);
  }
});

async function connectWallet() {
  const uri = store.get('nwc');
  if (!uri) { setStatus('wallet', 'err', 'not connected yet'); return; }
  try {
    connectedAt = null;
    nwc = new NWC(uri);
    nwc.subscribeNotifications((n) => {
      if (n.notification_type === 'payment_received' && n.notification?.type !== 'outgoing') handleIncoming(n.notification, 'notify');
    });
    const info = await nwc.request('get_info');
    connectedAt = Date.now() - 5000;
    const missing = ['pay_keysend', 'pay_invoice', 'list_transactions'].filter((m) => !info.methods?.includes(m));
    log(`wallet connected (${info.alias || 'Alby Hub'})${missing.length ? `; MISSING: ${missing.join(', ')}` : ''}`, missing.length ? 'err' : 'ok');
    setStatus('wallet', missing.length ? 'warn' : 'ok', 'connected');
    refreshBalance();
    if (!polling) { polling = true; poll(); }
  } catch (e) {
    setStatus('wallet', 'err', `not connected: ${e.message}`);
    log(`wallet error: ${e.message}`, 'err');
  }
}

let polling = false;
async function poll() {
  try {
    const from = nowSec() - LOOKBACK_SEC;
    const r = await nwc.request('list_transactions', { from, type: 'incoming', limit: 50 });
    for (const tx of (r.transactions || []).reverse()) {
      if (tx.type === 'incoming' && tx.settled_at && tx.state !== 'pending') await handleIncoming(tx, 'poll');
    }
  } catch (e) { console.warn('poll failed', e); }
  setTimeout(poll, POLL_MS);
}

async function refreshKeyStatus() {
  const on = store.get('boostsOn', false);
  keyOk = !!wmbSecretKey();
  setStatus('key', keyOk ? 'ok' : 'err', keyOk ? 'WMB key saved' : 'no WMB key');
  const ks = $('#setup-nsec-status');
  ks.textContent = keyOk ? `✓ WMB key saved (${WMB_NPUB.slice(0, 16)}…)` : 'Not entered yet.';
  ks.className = keyOk ? 'good' : 'bad';
  $('#boosts-on').checked = on;
  $('#setup-boosts').checked = on;
  setStatus('boosts', on ? (keyOk ? 'ok' : 'err') : 'off', on ? 'publishing' : 'off');
  updateStart();
}

let playlistOk = false, walletOk = false, keyOk = false;
function updateStart() {
  const missing = [!playlistOk && 'the playlist', !walletOk && 'the wallet', !keyOk && 'the WMB key'].filter(Boolean);
  const btn = $('#start');
  btn.disabled = missing.length > 0;
  btn.textContent = missing.length ? `Still needed: ${missing.join(', ')}` : (started ? 'Back to the Music' : 'Start the Music');
}
let started = false;

function wireOperator() {
  const panel = $('#operator');
  const toggle = () => panel.classList.toggle('open');
  $('#gear').addEventListener('click', toggle);
  document.addEventListener('keydown', (e) => {
    if (e.target.matches('input, textarea')) return;
    if (e.key === 'o') toggle();
    if (e.key === 'n' || e.key === 'ArrowRight') play(idx + 1);
    if (e.key === 'p' || e.key === 'ArrowLeft') play(idx - 1);
    if (e.key === ' ') { e.preventDefault(); audio.paused ? audio.play() : audio.pause(); }
    if (e.key === 'f') document.documentElement.requestFullscreen?.();
  });
  const saveNwc = (input) => {
    const v = input.value.trim();
    if (!v.startsWith('nostr+walletconnect://')) return alert('That is not an NWC connection string. It starts with nostr+walletconnect://');
    store.set('nwc', v); input.value = '';
    setStatus('wallet', 'warn', 'connecting…');
    connectWallet();
  };
  const saveNsec = () => {
    const v = $('#setup-nsec').value.trim();
    if (!v.startsWith('nsec1')) return alert('That is not an nsec. It starts with nsec1');
    if (!wmbSecretKey(v)) return alert('That nsec is not the WMB npub. Use the Western Mass Bitcoin Meetup key.');
    store.set('nsec', v); $('#setup-nsec').value = ''; refreshKeyStatus();
  };
  const loadFromInput = () => {
    const v = $('#setup-playlist').value.trim();
    try { if (!/^https:\/\//.test(v)) throw 0; new URL(v); } catch { return alert('Paste the playlist feed address, starting with https://'); }
    loadPlaylist(v);
  };
  const onEnter = (sel, fn) => $(sel).addEventListener('keydown', (e) => { if (e.key === 'Enter') fn(); });
  $('#setup-load').addEventListener('click', loadFromInput); onEnter('#setup-playlist', loadFromInput);
  $('#setup-connect').addEventListener('click', () => saveNwc($('#setup-nwc'))); onEnter('#setup-nwc', () => saveNwc($('#setup-nwc')));
  $('#setup-save-nsec').addEventListener('click', saveNsec); onEnter('#setup-nsec', saveNsec);
  $('#op-close').addEventListener('click', () => panel.classList.remove('open'));
  $('#open-setup').addEventListener('click', () => { panel.classList.remove('open'); $('#start-overlay').hidden = false; });
  $('#reload-playlist').addEventListener('click', () => store.get('playlistUrl') && loadPlaylist(store.get('playlistUrl')));
  const setBoosts = (on) => { store.set('boostsOn', on); refreshKeyStatus(); };
  $('#boosts-on').addEventListener('change', (e) => setBoosts(e.target.checked));
  $('#setup-boosts').addEventListener('change', (e) => setBoosts(e.target.checked));
  $('#forget').addEventListener('click', () => {
    if (!confirm('Remove the NWC string, the WMB nsec and the playlist from this browser?')) return;
    for (const k of ['nwc', 'nsec', 'playlistUrl', 'playlistCache', 'boostsOn']) store.del(k);
    location.reload();
  });
  $('#new-session').addEventListener('click', () => {
    if (!confirm('Clear the payout table? This does not touch the wallet.')) return;
    payouts.length = 0; store.set('payouts', []); renderPayouts();
  });
  $('#vol').value = store.get('vol', 0.35);
  audio.volume = $('#vol').value;
  $('#vol').addEventListener('input', (e) => { audio.volume = e.target.value; store.set('vol', +e.target.value); });
  $('#btn-prev').addEventListener('click', () => play(idx - 1));
  $('#btn-next').addEventListener('click', () => play(idx + 1));
  $('#btn-pause').addEventListener('click', () => (audio.paused ? audio.play() : audio.pause()));
  $('#c-prev').addEventListener('click', () => play(idx - 1));
  $('#c-next').addEventListener('click', () => play(idx + 1));
  $('#c-play').addEventListener('click', () => (audio.paused ? (audio.src ? audio.play() : play(idx)) : audio.pause()));
  $('#start').addEventListener('click', () => {
    $('#start-overlay').hidden = true;
    if (!started || !audio.src) play(idx);
    started = true; updateStart();
  });
}

drawQR();
$('#ln-address').textContent = LN_ADDRESS;
renderPayouts();
wireOperator();
refreshKeyStatus();
connectWallet();
if (store.get('playlistUrl')) {
  $('#setup-playlist').value = store.get('playlistUrl');
  loadPlaylist(store.get('playlistUrl'));
}
if (store.get('nwc')) $('#setup-nwc').placeholder = 'Saved. Paste a new string only to replace it.';
if (store.get('nsec')) $('#setup-nsec').placeholder = 'Saved. Paste a new nsec only to replace it.';

// exposed for testing from the console
window.jukebox = { computeSplits, trackAt, tracks: () => tracks, handleIncoming, history, _useWallet: (w) => { nwc = w; } };
