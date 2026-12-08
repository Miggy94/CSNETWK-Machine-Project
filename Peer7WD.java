import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Predicate;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 7WD (RFC 7WD-1) peer-to-peer 7 Wonders client. Java 17+.
 * Run:  java Peer7WD.java --name Alice --room cs-netwk-w3 --host 192.168.1.10 -v
 */
public class Peer7WD {
    // ---------------------------------------------------------------- constants
    static final int LOBBY_PRESENCE = 1, LOBBY_LEAVE = 2, LOBBY_START_VOTE = 3, LOBBY_START_ACK = 4, HELLO = 5,
            HELLO_ACK = 6, SEED_COMMIT = 7, SEED_REVEAL = 8, RING_CONFIRM = 9, CARD_COMMIT = 10, CARD_REVEAL = 11,
            ACTION_ANNOUNCE = 12, HAND_PASS = 13, RESOURCE_QUERY = 14, RESOURCE_OFFER = 15, RESOURCE_BUY = 16,
            AGE_END = 17, SCORE_REPORT = 18, GAME_END = 19, ERROR = 20, PING = 21, PONG = 22, DISCONNECT = 23,
            DIRECT_MESSAGE = 24, GROUP_MESSAGE = 25;
    static final String[] TN = { "ACK", "LOBBY_PRESENCE", "LOBBY_LEAVE", "LOBBY_START_VOTE", "LOBBY_START_ACK", "HELLO",
            "HELLO_ACK", "SEED_COMMIT", "SEED_REVEAL", "RING_CONFIRM", "CARD_COMMIT", "CARD_REVEAL", "ACTION_ANNOUNCE",
            "HAND_PASS", "RESOURCE_QUERY", "RESOURCE_OFFER", "RESOURCE_BUY", "AGE_END", "SCORE_REPORT", "GAME_END",
            "ERROR", "PING", "PONG", "DISCONNECT", "DIRECT_MESSAGE", "GROUP_MESSAGE" };
    static final int SENTINEL = 0xFFFF, MIN_P = 3, MAX_P = 7, WIN = 4;
    static long T_ACK = 50, RTO_INIT = 200, RTO_MAX = 3200, T_JOIN = 10000, T_SEED = 10000, T_TURN = 8000,
            T_RES = 5000, T_SCORE = 10000, T_ANN = 2000, T_STALE = 6000, T_QUIET = 3000, T_LOBBY = 120000;
    static int RETRY_MAX = 6;
    static final Set<String> RAW = Set.of("WOOD", "ORE", "CLAY", "STONE"), MANU = Set.of("GLASS", "PAPYRUS", "TEXTILE");

    // ---------------------------------------------------------------- tiny JSON
    static final class Json {
        static String write(Object o) { StringBuilder sb = new StringBuilder(); w(sb, o); return sb.toString(); }
        static void w(StringBuilder sb, Object o) {
            if (o == null) sb.append("null");
            else if (o instanceof String s) {
                sb.append('"');
                for (char c : s.toCharArray()) {
                    switch (c) {
                        case '"' -> sb.append("\\\"");
                        case '\\' -> sb.append("\\\\");
                        case '\n' -> sb.append("\\n");
                        case '\r' -> sb.append("\\r");
                        case '\t' -> sb.append("\\t");
                        default -> { if (c < 0x20) sb.append(String.format("\\u%04x", (int) c)); else sb.append(c); }
                    }
                }
                sb.append('"');
            } else if (o instanceof Map<?, ?> m) {
                sb.append('{'); boolean f = true;
                for (Map.Entry<?, ?> e : m.entrySet()) { if (!f) sb.append(','); f = false; w(sb, String.valueOf(e.getKey())); sb.append(':'); w(sb, e.getValue()); }
                sb.append('}');
            } else if (o instanceof List<?> l) {
                sb.append('['); boolean f = true;
                for (Object x : l) { if (!f) sb.append(','); f = false; w(sb, x); }
                sb.append(']');
            } else sb.append(o);
        }
        static Object parse(String s) {
            int[] p = { 0 }; Object o = val(s, p); ws(s, p);
            if (p[0] != s.length()) throw new IllegalArgumentException("trailing data");
            return o;
        }
        static void ws(String s, int[] p) { while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) p[0]++; }
        static Object val(String s, int[] p) {
            ws(s, p); char c = s.charAt(p[0]);
            if (c == '{') {
                p[0]++; Map<String, Object> m = new LinkedHashMap<>(); ws(s, p);
                if (s.charAt(p[0]) == '}') { p[0]++; return m; }
                while (true) {
                    ws(s, p); String k = (String) val(s, p); ws(s, p);
                    if (s.charAt(p[0]++) != ':') throw new IllegalArgumentException("expected :");
                    m.put(k, val(s, p)); ws(s, p);
                    char d = s.charAt(p[0]++);
                    if (d == '}') return m;
                    if (d != ',') throw new IllegalArgumentException("expected ,");
                }
            }
            if (c == '[') {
                p[0]++; List<Object> l = new ArrayList<>(); ws(s, p);
                if (s.charAt(p[0]) == ']') { p[0]++; return l; }
                while (true) {
                    l.add(val(s, p)); ws(s, p);
                    char d = s.charAt(p[0]++);
                    if (d == ']') return l;
                    if (d != ',') throw new IllegalArgumentException("expected ,");
                }
            }
            if (c == '"') {
                p[0]++; StringBuilder sb = new StringBuilder();
                while (true) {
                    char d = s.charAt(p[0]++);
                    if (d == '"') return sb.toString();
                    if (d == '\\') {
                        char e = s.charAt(p[0]++);
                        switch (e) {
                            case 'n' -> sb.append('\n'); case 'r' -> sb.append('\r'); case 't' -> sb.append('\t');
                            case 'u' -> { sb.append((char) Integer.parseInt(s.substring(p[0], p[0] + 4), 16)); p[0] += 4; }
                            default -> sb.append(e);
                        }
                    } else sb.append(d);
                }
            }
            if (s.startsWith("true", p[0])) { p[0] += 4; return Boolean.TRUE; }
            if (s.startsWith("false", p[0])) { p[0] += 5; return Boolean.FALSE; }
            if (s.startsWith("null", p[0])) { p[0] += 4; return null; }
            int st = p[0];
            while (p[0] < s.length() && "+-0123456789.eE".indexOf(s.charAt(p[0])) >= 0) p[0]++;
            if (st == p[0]) throw new IllegalArgumentException("bad json");
            return Long.parseLong(s.substring(st, p[0]));
        }
    }

    // ---------------------------------------------------------------- packet (32-byte header)
    static final class Pkt {
        int type, flags, sender; byte[] session = new byte[16]; long seq, ack; byte[] payload = new byte[0];
        byte[] encode() {
            ByteBuffer b = ByteBuffer.allocate(32 + payload.length);
            b.put((byte) 1).put((byte) type).put((byte) flags).put((byte) 0).put(session)
                    .putShort((short) sender).putShort((short) payload.length).putInt((int) seq).putInt((int) ack).put(payload);
            return b.array();
        }
        static Pkt decode(byte[] d, int len) {
            if (len < 32) throw new IllegalArgumentException("short datagram");
            ByteBuffer b = ByteBuffer.wrap(d, 0, len); Pkt p = new Pkt();
            if ((b.get() & 0xff) != 1) throw new IllegalArgumentException("bad version");
            p.type = b.get() & 0xff; p.flags = b.get() & 0xff; b.get();
            b.get(p.session); p.sender = b.getShort() & 0xffff; int pl = b.getShort() & 0xffff;
            p.seq = b.getInt() & 0xffffffffL; p.ack = b.getInt() & 0xffffffffL;
            if (len - 32 < pl) throw new IllegalArgumentException("truncated payload");
            p.payload = new byte[pl]; b.get(p.payload);
            return p;
        }
    }

    // ---------------------------------------------------------------- card data
    static final class Card { String name, color, cost = "", effects = "", chainFrom = ""; int[][] cnt = new int[4][8]; }
    static final class Stage { String cost = "", effects = ""; }
    static final class Board { String name, side, start; List<Stage> stages = new ArrayList<>(); }

    static Map<String, Card> CARDS = new TreeMap<>();
    static Map<String, Board> BOARDS = new TreeMap<>(); // key name|side

    static void loadData(String cardsCsv, String boardsCsv) throws IOException {
        for (String l : Files.readAllLines(Paths.get(cardsCsv))) {
            l = l.trim(); if (l.isEmpty() || l.startsWith("#") || l.startsWith("name,")) continue;
            String[] f = l.split(",", -1); String nm = f[0].trim(); int age = Integer.parseInt(f[1].trim());
            Card c = CARDS.get(nm);   // same name in several Ages (e.g. Loom) is one card with per-Age counts
            if (c == null) { c = new Card(); c.name = nm; c.color = f[2].trim().toUpperCase(); c.cost = f[3].trim(); c.effects = f[4].trim(); c.chainFrom = f[5].trim(); CARDS.put(nm, c); }
            for (int k = 3; k <= 7; k++) c.cnt[age][k] += (6 + k - 3 < f.length && !f[6 + k - 3].trim().isEmpty()) ? Integer.parseInt(f[6 + k - 3].trim()) : 0;
        }
        for (String l : Files.readAllLines(Paths.get(boardsCsv))) {
            l = l.trim(); if (l.isEmpty() || l.startsWith("#") || l.startsWith("name,")) continue;
            String[] f = l.split(",", -1);
            Board b = BOARDS.computeIfAbsent(f[0].trim() + "|" + f[1].trim().toUpperCase(), k -> new Board());
            b.name = f[0].trim(); b.side = f[1].trim().toUpperCase(); b.start = f[2].trim().toUpperCase();
            Stage s = new Stage(); s.cost = f[4].trim(); s.effects = f.length > 5 ? f[5].trim() : "";
            b.stages.add(s);
        }
    }
    static List<String> boardNames() { Set<String> s = new TreeSet<>(); for (Board b : BOARDS.values()) s.add(b.name); return new ArrayList<>(s); }

    static String[][] effects(String e) {
        if (e == null || e.isEmpty() || e.equals("-")) return new String[0][];
        String[] parts = e.split(";"); String[][] r = new String[parts.length][];
        for (int i = 0; i < parts.length; i++) r[i] = parts[i].trim().split(":");
        return r;
    }

    // ---------------------------------------------------------------- crypto helpers
    static byte[] sha(byte[]... parts) {
        try { MessageDigest md = MessageDigest.getInstance("SHA-256"); for (byte[] p : parts) md.update(p); return md.digest(); }
        catch (Exception e) { throw new RuntimeException(e); }
    }
    static byte[] u8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static String hex(byte[] b) { StringBuilder sb = new StringBuilder(); for (byte x : b) sb.append(String.format("%02x", x)); return sb.toString(); }
    static byte[] unhex(String s) { byte[] r = new byte[s.length() / 2]; for (int i = 0; i < r.length; i++) r[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16); return r; }
    static String shaHex(String s) { return hex(sha(u8(s))); }
    static String randHex(int n) { byte[] b = new byte[n]; new SecureRandom().nextBytes(b); return hex(b); }

    /** Seeded PRNG: ChaCha20 keystream (key = seed, nonce = 0, counter = 0), 32-bit big-endian words modulo bound. */
    static final class Rng {
        byte[] ks; int pos = 0;
        Rng(byte[] seed) {
            try {
                Cipher c = Cipher.getInstance("ChaCha20");
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(seed, "ChaCha20"), new ChaCha20ParameterSpec(new byte[12], 0));
                ks = c.doFinal(new byte[16384]);
            } catch (Exception e) { throw new RuntimeException(e); }
        }
        int next(int bound) {
            long v = ((ks[pos] & 0xffL) << 24) | ((ks[pos + 1] & 0xffL) << 16) | ((ks[pos + 2] & 0xffL) << 8) | (ks[pos + 3] & 0xffL);
            pos += 4; return (int) (v % bound);
        }
        <T> void shuffle(List<T> l) { for (int i = l.size() - 1; i > 0; i--) Collections.swap(l, i, next(i + 1)); }
    }

    // ---------------------------------------------------------------- config / identity
    String name = "peer", room = "cs-netwk-w3", host = "127.0.0.1", bcast = "255.255.255.255", cardsFile = "cards.csv", boardsFile = "boards.csv";
    int gamePort = 0, lobbyPort = 7777;
    volatile boolean verbose = false; boolean auto = false, bothSides = false;
    byte[] sid; String myLobbyId; int myId; DatagramSocket gsock;
    volatile boolean running = true;

    // ---------------------------------------------------------------- shared state
    static final class PeerInfo { int id; String lobbyId, name, host; int port; }
    static final class Msg { int type, from; Map<String, Object> b; long at; boolean used; }
    static final class Infl { Pkt p; long due; }
    static final class Chan {
        int pid; InetSocketAddress addr; long nextSeq = 1, delivered = 0, srtt = 0; TreeMap<Long, Pkt> oob = new TreeMap<>();
        LinkedHashMap<Long, Infl> infl = new LinkedHashMap<>(); ArrayDeque<Pkt> pending = new ArrayDeque<>();
        long rto = RTO_INIT, baseRto = RTO_INIT, ackDue; int timeouts; boolean failed, ackPending;
    }
    static final class PS { int seat; Board board; List<String> built = new ArrayList<>(); int stages, coins = 3, tokens, defeats; }
    static final class Buy { int seat; String res; int qty, price; Buy(int s, String r, int q, int p) { seat = s; res = r; qty = q; price = p; } }
    static final class Plan { int cardCoins, total; List<Buy> buys = new ArrayList<>(); }
    static final class Choice { String card, action; Plan plan; }

    Map<Integer, PeerInfo> peers = new TreeMap<>();
    Map<Integer, Chan> chans = new ConcurrentHashMap<>();
    final List<Msg> inbox = new ArrayList<>();
    final Set<Integer> live = ConcurrentHashMap.newKeySet();
    final List<Pkt> early = new ArrayList<>(); volatile boolean ready = false;
    volatile boolean helloDone = false; volatile int curAge = 0, curTurn = 0;
    BlockingQueue<String> cmdQ = new LinkedBlockingQueue<>();
    Map<Integer, Long> lastPong = new ConcurrentHashMap<>();
    Map<String, Set<Integer>> reports = new ConcurrentHashMap<>();
    Map<Integer, Integer> misses = new HashMap<>();

    // ring / game
    byte[] seed; List<Integer> peerAt = new ArrayList<>(); Map<Integer, Integer> seatOf = new HashMap<>(); int mySeat;
    PS[] ps; List<List<String>> deck = new ArrayList<>(); List<String> hand = new ArrayList<>();
    Map<Integer, Integer> shieldsAnn = new HashMap<>();

    static long now() { return System.currentTimeMillis(); }
    void log(String s) { System.out.println("[" + String.format("%tT", new Date()) + "] " + s); }
    static Map<String, Object> map(Object... kv) { Map<String, Object> m = new LinkedHashMap<>(); for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]); return m; }
    static int gi(Map<String, Object> m, String k) { Object o = m.get(k); if (!(o instanceof Number n)) throw new IllegalArgumentException("missing/invalid field " + k); return n.intValue(); }
    static String gs(Map<String, Object> m, String k) { Object o = m.get(k); if (!(o instanceof String s)) throw new IllegalArgumentException("missing/invalid field " + k); return s; }

    void vlog(String dir, Pkt p, String who) {
        if (!verbose) return;
        String t = p.type >= 0 && p.type < TN.length ? TN[p.type] : "UNKNOWN(" + p.type + ")";
        System.out.println("[" + String.format("%tT.%<tL", new Date()) + "] " + dir + " " + who + " " + t + String.format(" (0x%02X)", p.type)
                + " seq=" + p.seq + " ack=" + p.ack + " flags=" + p.flags + " " + new String(p.payload, StandardCharsets.UTF_8));
    }

    // ================================================================ reliability layer / transport
    Pkt mk(int type, String json) {
        Pkt p = new Pkt(); p.type = type; p.session = sid; p.sender = myId; p.payload = u8(json); return p;
    }
    void rawSend(InetSocketAddress a, Pkt p, String who) {
        try { byte[] d = p.encode(); gsock.send(new DatagramPacket(d, d.length, a)); vlog("SEND ->", p, who); }
        catch (IOException e) { log("send failed: " + e); }
    }
    void tx(Chan c, Pkt p, boolean retx) {
        p.flags = (c.delivered > 0 ? 1 : 0) | (retx ? 2 : 0); p.ack = c.delivered; c.ackPending = false;
        rawSend(c.addr, p, "P" + c.pid);
    }
    void pump(Chan c) {
        while (!c.failed && c.infl.size() < WIN && !c.pending.isEmpty()) {
            Pkt p = c.pending.poll(); Infl i = new Infl(); i.p = p; i.due = now() + c.rto; c.infl.put(p.seq, i); tx(c, p, false);
        }
    }
    void sendRel(int pid, int type, Map<String, Object> body) {
        Chan c = chans.get(pid); if (c == null) return;
        synchronized (c) { if (c.failed) return; Pkt p = mk(type, Json.write(body)); p.seq = c.nextSeq++; c.pending.add(p); pump(c); }
    }
    void sendUnrel(int pid, int type, Map<String, Object> body) {
        Chan c = chans.get(pid); if (c == null) return;
        synchronized (c) { Pkt p = mk(type, Json.write(body)); p.seq = 0; tx(c, p, false); p.flags &= ~1; }
    }
    /** Broadcast = N-1 unicast sends over the reliable channels. */
    void bcast(int type, Map<String, Object> body) { for (int pid : new ArrayList<>(live)) if (pid != myId) sendRel(pid, type, body); }
    void bcastAll(int type, Map<String, Object> body) { for (int pid : chans.keySet()) sendRel(pid, type, body); }

    void timerLoop() {
        while (running) {
            try { Thread.sleep(10); } catch (InterruptedException e) { return; }
            long t = now(); List<Integer> failedNow = new ArrayList<>();
            for (Chan c : chans.values()) {
                synchronized (c) {
                    if (c.failed) continue;
                    if (c.ackPending && t >= c.ackDue) {
                        Pkt a = mk(0, "{}"); a.payload = new byte[0]; a.seq = 0; tx(c, a, false); a.flags = 1;
                    }
                    boolean any = false;
                    for (Infl i : c.infl.values()) if (t >= i.due) { any = true; break; }
                    if (any) {
                        c.timeouts++;
                        if (c.timeouts > RETRY_MAX) { c.failed = true; c.infl.clear(); c.pending.clear(); failedNow.add(c.pid); continue; }
                        c.rto = Math.min(c.rto * 2, RTO_MAX);
                        for (Infl i : c.infl.values()) if (t >= i.due) { i.due = t + c.rto; tx(c, i.p, true); }
                    }
                }
            }
            for (int pid : failedNow) onChanFailed(pid);
        }
    }

    void rxLoop() {
        byte[] buf = new byte[2048];
        while (running) {
            try {
                DatagramPacket dp = new DatagramPacket(buf, buf.length); gsock.receive(dp);
                Pkt p = Pkt.decode(dp.getData(), dp.getLength());
                if (!ready) { synchronized (early) { if (!ready) { early.add(p); continue; } } }
                onPacket(p);
            } catch (IOException e) { if (running) log("rx error " + e); }
            catch (Exception e) { log("MALFORMED datagram dropped: " + e.getMessage()); }
        }
    }

    void onPacket(Pkt p) {
        if (!Arrays.equals(p.session, sid)) return;
        Chan c = chans.get(p.sender); if (c == null) return;
        vlog("RECV <-", p, "P" + p.sender);
        List<Pkt> out = new ArrayList<>();
        synchronized (c) {
            if ((p.flags & 1) != 0) {
                boolean progress = false;
                for (Iterator<Long> it = c.infl.keySet().iterator(); it.hasNext(); ) { if (it.next() <= p.ack) { it.remove(); progress = true; } }
                if (progress) { c.timeouts = 0; c.rto = c.baseRto; pump(c); }
            }
            if (p.type == 0) return;                       // bare ACK
            if (p.seq == 0) out.add(p);                    // PING/PONG (unreliable)
            else {
                c.ackPending = true; c.ackDue = now() + T_ACK;
                if (p.seq <= c.delivered) return;           // duplicate: re-ACK only
                c.oob.put(p.seq, p);
                while (c.oob.containsKey(c.delivered + 1)) { out.add(c.oob.remove(c.delivered + 1)); c.delivered++; }
            }
        }
        for (Pkt q : out) deliver(q, c);
    }

    void deliver(Pkt p, Chan c) {
        Msg m = new Msg(); m.type = p.type; m.from = p.sender; m.at = now();
        try {
            Object o = Json.parse(new String(p.payload, StandardCharsets.UTF_8));
            if (!(o instanceof Map)) throw new IllegalArgumentException("payload not an object");
            @SuppressWarnings("unchecked") Map<String, Object> b = (Map<String, Object>) o; m.b = b;
            checkPhase(m);
        } catch (Exception e) {
            log("MALFORMED_MESSAGE from P" + p.sender + ": " + e.getMessage());
            bcastError("MALFORMED_MESSAGE", p.sender, "type " + p.type + ": " + e.getMessage(), null);
            return;
        }
        react(m);
        synchronized (inbox) { inbox.add(m); inbox.notifyAll(); }
    }

    void checkPhase(Msg m) {
        if (m.type == CARD_COMMIT || m.type == CARD_REVEAL || m.type == ACTION_ANNOUNCE || m.type == HAND_PASS) {
            int a = gi(m.b, "age"), t = gi(m.b, "turn");
            if (a < curAge || (a == curAge && t < curTurn - 1 && curTurn > 0)) {
                bcastError("OUT_OF_PHASE", m.from, TN[m.type] + " for age " + a + " turn " + t + " while at " + curAge + "/" + curTurn, null);
            }
        }
    }

    // ================================================================ reactive handlers (receiver thread)
    void react(Msg m) {
        switch (m.type) {
            case HELLO -> sendRel(m.from, HELLO_ACK, map());
            case PING -> sendUnrel(m.from, PONG, map("echo_sent_at_ms", m.b.get("sent_at_ms")));
            case PONG -> {
                lastPong.put(m.from, now());
                Chan c = chans.get(m.from);
                if (c != null && m.b.get("echo_sent_at_ms") instanceof Number n) synchronized (c) {
                    long rtt = Math.max(1, now() - n.longValue()); c.srtt = c.srtt == 0 ? rtt : (7 * c.srtt + rtt) / 8;
                    c.baseRto = Math.max(100, Math.min(RTO_MAX, 3 * c.srtt)); if (c.infl.isEmpty()) c.rto = c.baseRto;
                }
            }
            case RESOURCE_QUERY -> answerQuery(m);
            case RESOURCE_BUY -> log("RESOURCE_BUY from P" + m.from + ": " + m.b);
            case DIRECT_MESSAGE -> { if (helloDone) System.out.println("  [DM from P" + m.from + " " + nameOf(m.from) + "] " + m.b.get("text")); }
            case GROUP_MESSAGE -> { if (helloDone) System.out.println("  [GROUP P" + m.from + " " + nameOf(m.from) + "] " + m.b.get("text")); }
            case ERROR -> onError(m);
            case DISCONNECT -> {
                int target = m.b.get("peer_id") instanceof Number n ? n.intValue() : m.from;
                log("DISCONNECT from P" + m.from + " reason=" + m.b.get("reason") + " target=P" + target);
                markDisc(target, String.valueOf(m.b.get("reason")));
            }
            default -> { }
        }
    }
    String nameOf(int pid) { PeerInfo i = peers.get(pid); return i == null ? "?" : i.name; }

    void answerQuery(Msg m) {
        try {
            String res = gs(m.b, "resource");
            int avail = 0, price = 2;
            synchronized (this) {
                if (ps != null && seatOf.containsKey(m.from)) {
                    avail = sellable(mySeat, res); price = priceFor(seatOf.get(m.from), mySeat, res);
                }
            }
            sendRel(m.from, RESOURCE_OFFER, map("resource", res, "qty_available", avail, "price_per_unit", price));
        } catch (Exception e) { bcastError("MALFORMED_MESSAGE", m.from, "RESOURCE_QUERY: " + e.getMessage(), null); }
    }

    void bcastError(String code, int offendingPid, String detail, String incident) {
        Map<String, Object> b = map("code", code, "offending_peer", seatOf.getOrDefault(offendingPid, offendingPid), "detail", detail);
        if (incident != null) b.put("incident_id", incident);
        log("ERROR " + code + " offending=P" + offendingPid + " : " + detail);
        bcast(ERROR, b);
    }

    int pidOfSeatField(int v) { return (v >= 0 && v < peerAt.size() && !peerAt.isEmpty()) ? peerAt.get(v) : v; }

    void onError(Msg m) {
        String code = String.valueOf(m.b.get("code")); log("ERROR received from P" + m.from + ": " + m.b);
        if (!"TIMEOUT".equals(code) || !(m.b.get("offending_peer") instanceof Number n)) return;
        int off = pidOfSeatField(n.intValue()); String inc = m.b.get("incident_id") instanceof String s ? s : "retry:" + off;
        reports.computeIfAbsent(inc, k -> ConcurrentHashMap.newKeySet()).add(m.from);
        if (off == myId) return;
        final String fin = inc; final boolean isIncident = m.b.get("incident_id") != null; final String detail = String.valueOf(m.b.get("detail"));
        Thread t = new Thread(() -> {
            Set<Integer> rep = reports.get(fin);
            if (!rep.contains(myId)) {
                if (isIncident) {   // PING test with one retry (Section 7.9)
                    boolean ok = false;
                    for (int tries = 0; tries < 2 && !ok; tries++) {
                        long t0 = now(); sendUnrel(off, PING, map("sent_at_ms", t0));
                        long end = now() + T_RES;
                        while (now() < end && !ok) { if (lastPong.getOrDefault(off, 0L) >= t0) ok = true; else sleep(20); }
                    }
                    if (ok) { log("incident " + fin + ": P" + off + " answered PING, not corroborating"); return; }
                }
                rep.add(myId);
                Map<String, Object> b = map("code", "TIMEOUT", "offending_peer", seatOf.getOrDefault(off, off), "detail", detail);
                if (isIncident) b.put("incident_id", fin);
                bcast(ERROR, b);
            }
            checkConsensus(fin, off);
        });
        t.setDaemon(true); t.start();
    }

    void checkConsensus(String inc, int off) {
        Set<Integer> rep = reports.get(inc); if (rep == null) return;
        Set<Integer> need = new HashSet<>(live); need.remove(off);
        if (live.contains(off) && rep.containsAll(need)) {
            log("consensus reached on " + inc + ": P" + off + " DISCONNECTED");
            bcast(DISCONNECT, map("reason", "TIMEOUT", "peer_id", off));
            markDisc(off, "TIMEOUT");
        }
    }

    void onChanFailed(int pid) {
        log("!! channel to P" + pid + " exceeded RETRY_MAX; no further sends on it (RFC 6.3/12.4). If this is a HAND_PASS neighbour the turn may stall.");
        String inc = "retry:" + pid; reports.computeIfAbsent(inc, k -> ConcurrentHashMap.newKeySet()).add(myId);
        bcast(ERROR, map("code", "TIMEOUT", "offending_peer", seatOf.getOrDefault(pid, pid), "detail", "RETRY_MAX exceeded"));
        checkConsensus(inc, pid);
    }

    void markDisc(int pid, String reason) {
        if (pid == myId) return;
        if (!live.remove(pid)) return;
        log("*** P" + pid + " (" + nameOf(pid) + ") marked DISCONNECTED: " + reason);
        synchronized (inbox) { inbox.notifyAll(); }
        if (live.size() < MIN_P) {
            log("fewer than min_players remain: aborting session");
            bcast(DISCONNECT, map("reason", "QUORUM_LOST")); sleep(500); System.exit(2);
        }
    }
    static void sleep(long ms) { try { Thread.sleep(ms); } catch (InterruptedException e) { } }

    // ================================================================ barrier helpers
    Msg find(int type, int from, Predicate<Msg> f) {
        synchronized (inbox) {   // the receiver thread appends to inbox concurrently
            for (Msg m : inbox) if (m.type == type && m.from == from && f.test(m)) return m;
            return null;
        }
    }
    Set<Integer> liveOthers() { Set<Integer> s = new TreeSet<>(live); s.remove(myId); return s; }
    /** Waits until every still-live peer in 'from' has a matching message; returns peers satisfied. */
    Set<Integer> await(int type, Collection<Integer> from, Predicate<Msg> f, long ms) {
        long end = now() + ms; Set<Integer> got = new HashSet<>();
        synchronized (inbox) {
            while (true) {
                boolean all = true; got.clear();
                for (int p : from) { if (find(type, p, f) != null) got.add(p); else if (live.contains(p)) all = false; }
                if (all) return got;
                long rem = end - now(); if (rem <= 0) return got;
                try { inbox.wait(rem); } catch (InterruptedException e) { return got; }
            }
        }
    }
    static Predicate<Msg> turnF(int age, int turn) { return m -> m.b.get("age") instanceof Number a && m.b.get("turn") instanceof Number t && a.intValue() == age && t.intValue() == turn; }

    // ================================================================ LOBBY PHASE (7.1 - 7.4)
    static final class LE { String name, host; int port; long seen; }
    Pkt lobbyPkt(int type, Map<String, Object> body) {
        Pkt p = new Pkt(); p.type = type; p.session = sid; p.sender = SENTINEL; p.payload = u8(Json.write(body)); return p;
    }
    void lobbySend(DatagramSocket ls, int type, Map<String, Object> body) {
        try {
            Pkt p = lobbyPkt(type, body); byte[] d = p.encode();
            ls.send(new DatagramPacket(d, d.length, InetAddress.getByName(bcast), lobbyPort)); vlog("SEND ->", p, "LOBBY-BCAST");
        } catch (IOException e) { log("lobby send failed: " + e); }
    }
    static String rosterHash(Collection<String> ids) { return shaHex(String.join(",", new TreeSet<>(ids))); }

    void lobby() throws Exception {
        DatagramSocket ls = new DatagramSocket(null); ls.setReuseAddress(true); ls.setBroadcast(true);
        ls.bind(new InetSocketAddress(lobbyPort)); ls.setSoTimeout(100);
        Map<String, LE> roster = new ConcurrentHashMap<>();
        LE me = new LE(); me.name = name; me.host = host; me.port = gamePort; me.seen = now(); roster.put(myLobbyId, me);
        Map<String, Set<String>> acks = new HashMap<>();
        long start = now(), lastPres = 0, changed = now(), lastVote = 0, forcedAt = 0; String proposed = null; boolean forced = false;
        log("Lobby: searching for players in room (lobby_id=" + hex(sid) + ")  [roster=1]");
        byte[] buf = new byte[2048];
        while (true) {
            long t = now();
            if (t - lastPres >= T_ANN) {
                lobbySend(ls, LOBBY_PRESENCE, map("lobby_peer_id", myLobbyId, "display_name", name, "host", host, "port", gamePort)); lastPres = t; me.seen = t;
            }
            for (Iterator<Map.Entry<String, LE>> it = roster.entrySet().iterator(); it.hasNext(); ) {
                Map.Entry<String, LE> e = it.next();
                if (!e.getKey().equals(myLobbyId) && t - e.getValue().seen > T_STALE) { it.remove(); changed = t; log("Lobby: pruned stale " + e.getValue().name + " roster=" + roster.size()); }
            }
            try {
                DatagramPacket dp = new DatagramPacket(buf, buf.length); ls.receive(dp);
                Pkt p = Pkt.decode(dp.getData(), dp.getLength());
                if (Arrays.equals(p.session, sid) && p.sender == SENTINEL) {
                    @SuppressWarnings("unchecked") Map<String, Object> b = (Map<String, Object>) Json.parse(new String(p.payload, StandardCharsets.UTF_8));
                    vlog("RECV <-", p, "LOBBY");
                    switch (p.type) {
                        case LOBBY_PRESENCE -> {
                            String id = gs(b, "lobby_peer_id");
                            if (!id.equals(myLobbyId)) {
                                LE e = roster.get(id);
                                if (e == null) { e = new LE(); roster.put(id, e); changed = t; log("Lobby: " + gs(b, "display_name") + " joined, roster=" + roster.size()); }
                                e.name = gs(b, "display_name"); e.host = gs(b, "host"); e.port = gi(b, "port"); e.seen = t;
                            }
                        }
                        case LOBBY_LEAVE -> { if (roster.remove(gs(b, "lobby_peer_id")) != null) { changed = t; log("Lobby: peer left, roster=" + roster.size()); } }
                        case LOBBY_START_VOTE -> {
                            @SuppressWarnings("unchecked") List<String> parts = (List<String>) b.get("participants");
                            if (new TreeSet<>(parts).equals(new TreeSet<>(roster.keySet()))) {
                                String h = rosterHash(parts); acks.computeIfAbsent(h, k -> new HashSet<>()).add(myLobbyId);
                                lobbySend(ls, LOBBY_START_ACK, map("participants_hash", h, "lobby_peer_id", myLobbyId));
                            }
                        }
                        case LOBBY_START_ACK -> { if (b.get("lobby_peer_id") instanceof String id) acks.computeIfAbsent(gs(b, "participants_hash"), k -> new HashSet<>()).add(id); }
                        default -> { }
                    }
                }
            } catch (SocketTimeoutException e) { } catch (Exception e) { log("lobby: bad datagram " + e.getMessage()); }

            t = now(); int n = roster.size(); String curHash = rosterHash(roster.keySet());
            Set<String> a = acks.get(curHash);
            if (n >= MIN_P && n <= MAX_P && a != null && a.containsAll(roster.keySet())) {
                log("Lobby CLOSED with " + n + " players");
                List<String> ids = new ArrayList<>(new TreeSet<>(roster.keySet()));
                for (int i = 0; i < ids.size(); i++) {
                    PeerInfo pi = new PeerInfo(); pi.id = i + 1; pi.lobbyId = ids.get(i); LE e = roster.get(pi.lobbyId);
                    pi.name = e.name; pi.host = e.host; pi.port = e.port; peers.put(pi.id, pi); if (pi.lobbyId.equals(myLobbyId)) myId = pi.id;
                }
                final DatagramSocket fl = ls; final String fh = curHash;
                Thread g = new Thread(() -> { for (int i = 0; i < 10; i++) { lobbySend(fl, LOBBY_START_ACK, map("participants_hash", fh, "lobby_peer_id", myLobbyId)); sleep(500); } fl.close(); });
                g.setDaemon(true); g.start();
                return;
            }
            boolean quiet = t - changed >= T_QUIET;
            if (n >= MIN_P && n <= MAX_P && quiet && (!curHash.equals(proposed) || t - lastVote >= T_QUIET)) {
                proposed = curHash; lastVote = t; acks.computeIfAbsent(curHash, k -> new HashSet<>()).add(myLobbyId);
                lobbySend(ls, LOBBY_START_VOTE, map("participants", new ArrayList<>(new TreeSet<>(roster.keySet()))));
                lobbySend(ls, LOBBY_START_ACK, map("participants_hash", curHash, "lobby_peer_id", myLobbyId));
            }
            if (!forced && t - start >= T_LOBBY) {
                if (n >= MIN_P && n <= MAX_P) {
                    forced = true; forcedAt = t; proposed = curHash; lastVote = t; acks.computeIfAbsent(curHash, k -> new HashSet<>()).add(myLobbyId);
                    log("Lobby: T_LOBBY_TIMEOUT, forcing final START_VOTE");
                    lobbySend(ls, LOBBY_START_VOTE, map("participants", new ArrayList<>(new TreeSet<>(roster.keySet()))));
                } else { lobbySend(ls, LOBBY_LEAVE, map("lobby_peer_id", myLobbyId)); ls.close(); throw new IllegalStateException("not enough players found"); }
            } else if (forced && t - forcedAt >= T_LOBBY) {
                lobbySend(ls, LOBBY_LEAVE, map("lobby_peer_id", myLobbyId)); ls.close(); throw new IllegalStateException("forced START_VOTE did not reach agreement");
            }
        }
    }

    // ================================================================ HELLO (7.5)
    void hello() {
        for (PeerInfo pi : peers.values()) if (pi.id != myId) {
            Chan c = new Chan(); c.pid = pi.id; c.addr = new InetSocketAddress(pi.host, pi.port); chans.put(pi.id, c);
        }
        live.addAll(peers.keySet());
        synchronized (early) { ready = true; for (Pkt p : early) onPacket(p); early.clear(); }
        for (int pid : liveOthers()) sendRel(pid, HELLO, map());
        Set<Integer> got = await(HELLO_ACK, liveOthers(), m -> true, T_JOIN);
        for (int pid : liveOthers()) if (!got.contains(pid)) { log("HELLO: no answer from P" + pid + ", dropping"); live.remove(pid); }
        if (live.size() < MIN_P) { log("Session aborted: fewer than min_players live after T_JOIN_TIMEOUT"); bcast(DISCONNECT, map("reason", "QUORUM_LOST")); sleep(500); System.exit(1); }
        helloDone = true;
        log("Channels established with " + liveOthers());
    }

    // ================================================================ randomness ceremony (7.6)
    List<List<String>> decks = new ArrayList<>(); Board myBoard;
    byte[] sidx(byte[] seed, String s) { return sha(seed, u8(s)); }

    void seedPhase() {
        byte[] nonce = new byte[32]; new SecureRandom().nextBytes(nonce);
        bcast(SEED_COMMIT, map("commitment", hex(sha(nonce))));
        Set<Integer> others = liveOthers(); Set<Integer> got = await(SEED_COMMIT, others, m -> true, T_SEED);
        for (int p : others) if (!got.contains(p)) markDisc(p, "TIMEOUT (SEED_COMMIT)");
        bcast(SEED_REVEAL, map("nonce", hex(nonce)));
        others = liveOthers(); got = await(SEED_REVEAL, others, m -> true, T_SEED);
        Map<Integer, byte[]> ns = new TreeMap<>(); ns.put(myId, nonce);
        for (int p : others) {
            if (!live.contains(p)) continue;
            Msg r = find(SEED_REVEAL, p, m -> true), c = find(SEED_COMMIT, p, m -> true);
            if (r == null || c == null) { markDisc(p, "TIMEOUT (SEED_REVEAL)"); continue; }
            try {
                byte[] n = unhex(gs(r.b, "nonce"));
                if (!hex(sha(n)).equals(gs(c.b, "commitment"))) throw new IllegalArgumentException("hash mismatch");
                ns.put(p, n);
            } catch (Exception e) { bcastError("COMMITMENT_MISMATCH", p, "SEED_REVEAL does not match SEED_COMMIT", null); markDisc(p, "PROTOCOL_VIOLATION (SEED_REVEAL)"); }
        }
        List<byte[]> parts = new ArrayList<>(); for (int p : new TreeSet<>(ns.keySet())) if (live.contains(p) || p == myId) parts.add(ns.get(p));
        seed = sha(parts.toArray(new byte[0][]));
        log("Shared seed = " + hex(seed));
        derive(new ArrayList<>(live));
        bcast(RING_CONFIRM, map("seat", mySeat, "wonder_board", myBoard.name, "wonder_side", myBoard.side));
        others = liveOthers(); got = await(RING_CONFIRM, others, m -> true, T_SEED);
        for (int p : others) {
            Msg m = find(RING_CONFIRM, p, x -> true);
            if (m == null) { markDisc(p, "TIMEOUT (RING_CONFIRM)"); continue; }
            Board eb = ps[seatOf.get(p)].board;
            if (gi(m.b, "seat") != seatOf.get(p) || !eb.name.equals(m.b.get("wonder_board")) || !eb.side.equals(m.b.get("wonder_side"))) {
                bcastError("RING_MISMATCH", p, "RING_CONFIRM disagrees with local derivation", null);
                log("RING MISMATCH from P" + p); markDisc(p, "PROTOCOL_VIOLATION (RING_CONFIRM)");
            }
        }
    }

    void derive(List<Integer> liveList) {
        int k = liveList.size();
        List<Integer> ring = new ArrayList<>(liveList);
        ring.sort(Comparator.comparing(p -> hex(sha(seed, new byte[] { (byte) (int) p }))));
        peerAt = ring; seatOf.clear(); for (int i = 0; i < k; i++) seatOf.put(ring.get(i), i);
        mySeat = seatOf.get(myId);
        List<String> bn = boardNames(); bn.sort(Comparator.comparing(n -> hex(sha(seed, u8(n)))));
        if (bn.size() < k) throw new IllegalStateException("boards.csv has fewer than " + k + " boards");
        ps = new PS[k];
        for (int i = 0; i < k; i++) {
            PS s = new PS(); s.seat = i; String n = bn.get(i); String side = "A";
            if (bothSides && BOARDS.containsKey(n + "|B")) { byte[] h = sha(seed, u8(n), u8("side")); side = (h[h.length - 1] & 1) == 0 ? "A" : "B"; }
            s.board = BOARDS.get(n + "|" + side); ps[i] = s;
        }
        myBoard = ps[mySeat].board;
        List<String> guilds = new ArrayList<>(); for (Card c : CARDS.values()) if (c.color.equals("PURPLE")) guilds.add(c.name);
        guilds.sort(Comparator.comparing(n -> hex(sha(seed, u8(n)))));
        guilds = new ArrayList<>(guilds.subList(0, Math.min(k + 2, guilds.size())));
        Rng rng = new Rng(seed); decks.clear();
        for (int age = 1; age <= 3; age++) {
            List<String> d = new ArrayList<>();
            for (Card c : CARDS.values()) if (!c.color.equals("PURPLE")) for (int i = 0; i < c.cnt[age][k]; i++) d.add(c.name);
            if (age == 3) d.addAll(guilds);
            Collections.sort(d); rng.shuffle(d);   // canonical (sorted) order before the seeded shuffle
            if (d.size() != 7 * k) log("WARNING: Age " + age + " deck has " + d.size() + " cards, expected " + 7 * k + " (check cards.csv counts)");
            decks.add(d);
        }
        log("Ring (seat order): " + ring + "; my seat=" + mySeat + "; board=" + myBoard.name + " side " + myBoard.side);
    }

    // ================================================================ rules helpers (public log)
    int nb(int seat, int dir) {
        int k = peerAt.size(), s = seat;
        for (int n = 0; n < k; n++) { s = ((s + dir) % k + k) % k; if (s == seat) return -1; if (live.contains(peerAt.get(s))) return s; }
        return -1;
    }
    int sellable(int seat, String res) {
        PS p = ps[seat]; int q = res.equals(p.board.start) ? 1 : 0;
        for (String c : p.built) { Card cd = CARDS.get(c); if (cd != null && (cd.color.equals("BROWN") || cd.color.equals("GREY")))
            for (String[] e : effects(cd.effects)) if (e[0].equals("res") && e[1].equals(res)) q += e.length > 2 ? Integer.parseInt(e[2]) : 1; }
        return q;
    }
    List<String[]> allEffects(PS p) {
        List<String[]> l = new ArrayList<>();
        for (String c : p.built) { Card cd = CARDS.get(c); if (cd != null) l.addAll(Arrays.asList(effects(cd.effects))); }
        for (int i = 0; i < p.stages; i++) l.addAll(Arrays.asList(effects(p.board.stages.get(i).effects)));
        return l;
    }
    /** price the buyer pays when buying 'res' from the seller seat (1 with a matching discount, else 2). */
    int priceFor(int buyer, int seller, String res) {
        String cat = RAW.contains(res) ? "RAW" : "MANU"; PS b = ps[buyer];
        boolean isLeft = seller == nb(buyer, -1), isRight = seller == nb(buyer, +1);
        for (String[] e : allEffects(b)) if (e[0].equals("disc") && e[1].equals(cat)) {
            if ((isLeft && e[2].contains("L")) || (isRight && e[2].contains("R"))) return 1;
        }
        return 2;
    }
    int shields(PS p) { int s = 0; for (String[] e : allEffects(p)) if (e[0].startsWith("shield")) s += Integer.parseInt(e[1]); return s; }
    int count(int seat, String color, String scope) {
        int tot = 0;
        for (char ch : scope.toCharArray()) {
            int s = ch == 'S' ? seat : ch == 'L' ? nb(seat, -1) : nb(seat, +1); if (s < 0) continue;
            PS p = ps[s];
            Set<String> cs = new HashSet<>(Arrays.asList(color.split("/")));
            if (cs.contains("STAGE") || cs.contains("WONDER")) tot += p.stages; else if (cs.contains("DEFEAT")) tot += p.defeats;
            else for (String c : p.built) if (cs.contains(CARDS.get(c).color)) tot++;
        }
        return tot;
    }

    // ---- cost parsing and payment planning
    static Map<String, Integer> needOf(String cost, int[] coins) {
        Map<String, Integer> m = new HashMap<>(); coins[0] = 0;
        if (cost == null || cost.isEmpty() || cost.equals("-")) return m;
        for (String t : cost.split("\\|")) { t = t.trim(); if (t.startsWith("coins=")) coins[0] += Integer.parseInt(t.substring(6)); else if (!t.isEmpty()) { String[] q = t.split(":"); m.merge(q[0].toUpperCase(), q.length > 1 ? Integer.parseInt(q[1]) : 1, Integer::sum); } }
        return m;
    }
    synchronized Plan plan(String cost, Set<Integer> excl) {
        int[] cc = new int[1]; Map<String, Integer> need = needOf(cost, cc); PS me = ps[mySeat];
        Map<String, Integer> have = new HashMap<>(); have.put(me.board.start, 1); List<String[]> choices = new ArrayList<>();
        for (String[] e : allEffects(me)) {
            if (e[0].equals("res")) have.merge(e[1], e.length > 2 ? Integer.parseInt(e[2]) : 1, Integer::sum);
            else if (e[0].equals("rc")) choices.add(e[1].split("/"));
        }
        if (cc[0] > me.coins) return null;
        Plan[] best = { null }; search(choices, 0, have, need, cc[0], excl, best); return best[0];
    }
    void search(List<String[]> ch, int i, Map<String, Integer> have, Map<String, Integer> need, int cc, Set<Integer> excl, Plan[] best) {
        if (i == ch.size()) { Plan p = buyPlan(need, have, cc, excl); if (p != null && (best[0] == null || p.total < best[0].total)) best[0] = p; return; }
        for (String r : ch.get(i)) { have.merge(r, 1, Integer::sum); search(ch, i + 1, have, need, cc, excl, best); have.merge(r, -1, Integer::sum); }
    }
    Plan buyPlan(Map<String, Integer> need, Map<String, Integer> have, int cc, Set<Integer> excl) {
        Plan p = new Plan(); p.cardCoins = cc; int total = cc;
        int l = nb(mySeat, -1), r = nb(mySeat, +1);
        for (Map.Entry<String, Integer> e : need.entrySet()) {
            int d = e.getValue() - have.getOrDefault(e.getKey(), 0); if (d <= 0) continue;
            List<int[]> sell = new ArrayList<>();
            for (int s : new TreeSet<>(Arrays.asList(l, r))) if (s >= 0 && s != mySeat && !excl.contains(s)) sell.add(new int[] { s, priceFor(mySeat, s, e.getKey()), sellable(s, e.getKey()) });
            sell.sort(Comparator.comparingInt(a -> a[1]));
            for (int[] s : sell) { int take = Math.min(d, s[2]); if (take > 0) { p.buys.add(new Buy(s[0], e.getKey(), take, s[1])); total += take * s[1]; d -= take; } }
            if (d > 0) return null;
        }
        if (total > ps[mySeat].coins) return null;
        p.total = total; return p;
    }

    // ================================================================ turn engine (7.7 - 7.9)
    List<Choice> options(List<String> hand) {
        List<Choice> out = new ArrayList<>(); PS me = ps[mySeat];
        for (String cn : hand) {
            Card c = CARDS.get(cn); if (c == null) continue;
            if (!me.built.contains(cn)) {
                boolean chain = false; for (String ch : c.chainFrom.split("\\|")) if (!ch.isEmpty() && me.built.contains(ch.trim())) chain = true;
                Plan p = chain ? new Plan() : plan(c.cost, new HashSet<>());
                if (p != null) { Choice x = new Choice(); x.card = cn; x.action = "BUILD"; x.plan = p; out.add(x); }
            }
            if (me.stages < me.board.stages.size()) {
                Plan p = plan(me.board.stages.get(me.stages).cost, new HashSet<>());
                if (p != null) { Choice x = new Choice(); x.card = cn; x.action = "WONDER_STAGE"; x.plan = p; out.add(x); }
            }
            Choice d = new Choice(); d.card = cn; d.action = "DISCARD"; out.add(d);
        }
        return out;
    }
    Choice choose(List<String> hand) {
        List<Choice> opts = options(hand); Random rnd = new Random();
        if (auto) {
            List<Choice> b = new ArrayList<>(); for (Choice c : opts) if (c.action.equals("BUILD")) b.add(c);
            List<Choice> w = new ArrayList<>(); for (Choice c : opts) if (c.action.equals("WONDER_STAGE")) w.add(c);
            int r = rnd.nextInt(10);
            if (!b.isEmpty() && r < 7) return b.get(rnd.nextInt(b.size()));
            if (!w.isEmpty() && r < 9) return w.get(rnd.nextInt(w.size()));
            return opts.get(rnd.nextInt(opts.size()));
        }
        while (true) {
            PS me = ps[mySeat];
            System.out.println("\n=== Age " + curAge + " Turn " + curTurn + " | coins " + me.coins + " | built " + me.built + " | stages " + me.stages + "/" + me.board.stages.size());
            for (int i = 0; i < hand.size(); i++) {
                Card c = CARDS.get(hand.get(i)); StringBuilder sb = new StringBuilder();
                for (Choice o : opts) if (o.card.equals(hand.get(i)) && !o.action.equals("DISCARD")) sb.append(o.action.equals("BUILD") ? " [b]" : " [w]");
                System.out.println("  " + (i + 1) + ") " + hand.get(i) + " (" + (c == null ? "?" : c.color + ", cost " + c.cost + ", " + c.effects) + ")" + sb);
            }
            System.out.println("Enter: b <n> (build) | w <n> (wonder stage) | d <n> (discard)   [/hand /dm <id> <txt> /gm <txt> /verbose /quit]");
            String l; try { l = cmdQ.take().trim(); } catch (InterruptedException e) { return opts.get(0); }
            String[] t = l.split("\\s+");
            try {
                int idx = Integer.parseInt(t[1]) - 1; String card = hand.get(idx);
                String act = t[0].equals("b") ? "BUILD" : t[0].equals("w") ? "WONDER_STAGE" : t[0].equals("d") ? "DISCARD" : "";
                for (Choice o : opts) if (o.card.equals(card) && o.action.equals(act)) return o;
                System.out.println("That move is not legal/affordable.");
            } catch (Exception e) { System.out.println("Bad input."); }
        }
    }

    void sendQuery(int pid, String res, int qty) { sendRel(pid, RESOURCE_QUERY, map("resource", res, "qty", qty)); }
    Msg waitOffer(int pid, String res, long since, long ms) {
        long end = now() + ms;
        synchronized (inbox) {
            while (true) {
                for (Msg m : inbox) if (m.type == RESOURCE_OFFER && m.from == pid && !m.used && m.at >= since && res.equals(m.b.get("resource"))) { m.used = true; return m; }
                long rem = end - now(); if (rem <= 0) return null;
                try { inbox.wait(rem); } catch (InterruptedException e) { return null; }
            }
        }
    }
    /** Runs the trading exchange for a plan. Returns cost_paid map or null if a seller never answered. */
    Map<String, Object> trade(Plan pl, int[] failedSeat) {
        List<Object[]> accepted = new ArrayList<>(); // {Buy, price}
        for (Buy b : pl.buys) {
            int pid = peerAt.get(b.seat); Msg offer = null;
            for (int attempt = 0; attempt < 2 && offer == null; attempt++) { long t0 = now(); sendQuery(pid, b.res, b.qty); offer = waitOffer(pid, b.res, t0, T_RES); }
            if (offer == null) { failedSeat[0] = b.seat; return null; }
            int avail = gi(offer.b, "qty_available"), price = gi(offer.b, "price_per_unit");
            if (avail < b.qty) { log("P" + pid + " offered fewer units than planned"); failedSeat[0] = b.seat; return null; }
            accepted.add(new Object[] { b, price });
        }
        int coins = pl.cardCoins; List<Object> bought = new ArrayList<>();
        for (Object[] a : accepted) {
            Buy b = (Buy) a[0]; int price = (Integer) a[1]; coins += b.qty * price;
            sendRel(peerAt.get(b.seat), RESOURCE_BUY, map("resource", b.res, "qty", b.qty, "coins", b.qty * price));
            bought.add(map("from_seat", b.seat, "resource", b.res, "qty", b.qty));
        }
        return map("coins", coins, "resources_bought", bought);
    }

    void draftTurn(int age, int turn) {
        curAge = age; curTurn = turn;
        Choice ch = choose(hand);
        String nonce = randHex(32); String commit = shaHex(ch.card + ch.action + nonce);
        bcast(CARD_COMMIT, map("age", age, "turn", turn, "commitment", commit));
        Predicate<Msg> f = turnF(age, turn); Set<Integer> others = liveOthers();
        Set<Integer> got = await(CARD_COMMIT, others, f, T_TURN);
        for (int p : others) {
            if (!live.contains(p)) continue;
            if (!got.contains(p)) { int ms = misses.merge(p, 1, Integer::sum); log("P" + p + " missed CARD_COMMIT barrier (" + ms + ")"); if (ms >= 2) markDisc(p, "TIMEOUT (two missed T_TURN_TIMEOUT barriers)"); }
            else misses.put(p, 0);
        }
        Map<String, Object> rv = map("age", age, "turn", turn, "action", ch.action, "nonce", nonce);
        if (ch.action.equals("BUILD")) rv.put("card_id", ch.card);
        bcast(CARD_REVEAL, rv);
        Set<Integer> active = new HashSet<>(); active.add(myId);
        Set<Integer> committers = new HashSet<>(); for (int p : liveOthers()) if (got.contains(p)) committers.add(p);
        await(CARD_REVEAL, committers, f, T_TURN);
        for (int p : committers) {
            if (!live.contains(p)) continue;
            Msg r = find(CARD_REVEAL, p, f), c = find(CARD_COMMIT, p, f);
            if (r == null) { log("P" + p + " committed but never revealed"); continue; }
            if (verifyReveal(r, gs(c.b, "commitment"))) active.add(p);
            else { bcastError("COMMITMENT_MISMATCH", p, "CARD_REVEAL does not match CARD_COMMIT (age " + age + " turn " + turn + ")", null); markDisc(p, "PROTOCOL_VIOLATION"); }
        }
        // RESOLVE (private) + ANNOUNCE
        Map<String, Object> ann = new LinkedHashMap<>(); String action = ch.action; Map<String, Object> cost = map("coins", 0, "resources_bought", new ArrayList<>());
        if (action.equals("BUILD") || action.equals("WONDER_STAGE")) {
            Card c = CARDS.get(ch.card); PS me = ps[mySeat];
            String costStr = action.equals("BUILD") ? c.cost : me.board.stages.get(me.stages).cost;
            boolean chain = false;
            if (action.equals("BUILD")) for (String x : c.chainFrom.split("\\|")) if (!x.isEmpty() && me.built.contains(x.trim())) chain = true;
            if (!chain) {
                Plan pl = ch.plan; Set<Integer> excl = new HashSet<>(); Map<String, Object> paid = null; int[] fs = { -1 };
                for (int round = 0; round < 2 && pl != null; round++) {
                    if (pl.buys.isEmpty()) { paid = map("coins", pl.cardCoins, "resources_bought", new ArrayList<>()); break; }
                    paid = trade(pl, fs);
                    if (paid != null) break;
                    excl.add(fs[0]); pl = plan(costStr, excl);
                    log("Seller seat " + fs[0] + " silent, " + (pl == null ? "falling back to discard" : "re-planning with the other neighbour"));
                }
                if (paid == null) {   // fall back to DISCARD + corroborated TIMEOUT incident
                    String inc = randHex(8); int off = peerAt.get(fs[0] >= 0 ? fs[0] : nb(mySeat, -1));
                    reports.computeIfAbsent(inc, k -> ConcurrentHashMap.newKeySet()).add(myId);
                    bcastError("TIMEOUT", off, "no RESOURCE_OFFER within T_RESOURCE_TIMEOUT", inc);
                    action = "DISCARD";
                } else cost = paid;
            }
        }
        if (action.equals("BUILD")) { ann = map("action", "BUILD", "age", age, "turn", turn, "card_id", ch.card, "cost_paid", cost); }
        else if (action.equals("WONDER_STAGE")) { ann = map("action", "WONDER_STAGE", "age", age, "turn", turn, "stage_index", ps[mySeat].stages + 1, "cost_paid", cost); }
        else ann = map("action", "DISCARD", "age", age, "turn", turn);
        bcast(ACTION_ANNOUNCE, ann);
        Map<Integer, Map<String, Object>> anns = new HashMap<>(); anns.put(myId, ann);
        Set<Integer> others2 = new TreeSet<>(active); others2.remove(myId);
        await(ACTION_ANNOUNCE, others2, f, T_TURN);
        for (int p : others2) { Msg a = find(ACTION_ANNOUNCE, p, f); if (a != null && live.contains(p)) anns.put(p, a.b); }
        synchronized (this) { applyTurn(anns); }
        // PASS
        List<String> rest = new ArrayList<>(hand); rest.remove(ch.card);
        if (turn == 6) rest.clear();
        int dir = age == 2 ? +1 : -1; int to = nb(mySeat, dir), from = nb(mySeat, -dir);
        if (to >= 0) sendRel(peerAt.get(to), HAND_PASS, map("age", age, "turn", turn, "cards", new ArrayList<>(rest)));
        hand = new ArrayList<>();
        if (from >= 0) {
            int fp = peerAt.get(from); await(HAND_PASS, List.of(fp), f, T_TURN * 2);
            Msg hp = find(HAND_PASS, fp, f);
            if (hp != null) { for (Object o : (List<?>) hp.b.get("cards")) hand.add(String.valueOf(o)); }
            else log("!! no inbound HAND_PASS from P" + fp + " for age " + age + " turn " + turn + " (stalled neighbour?)");
        }
    }

    boolean verifyReveal(Msg r, String commitment) {
        try {
            String action = gs(r.b, "action"), nonce = gs(r.b, "nonce");
            if (action.equals("BUILD")) return shaHex(gs(r.b, "card_id") + action + nonce).equals(commitment);
            for (String cn : CARDS.keySet()) if (shaHex(cn + action + nonce).equals(commitment)) return true;  // card hidden: brute-force the database
            return false;
        } catch (Exception e) { return false; }
    }

    /** Apply one turn's public announcements to the Public Log (identically on every peer). */
    @SuppressWarnings("unchecked")
    void applyTurn(Map<Integer, Map<String, Object>> anns) {
        List<Integer> seats = new ArrayList<>(); for (int p : anns.keySet()) seats.add(seatOf.get(p)); Collections.sort(seats);
        Map<Integer, Map<String, Object>> bySeat = new HashMap<>(); for (int p : anns.keySet()) bySeat.put(seatOf.get(p), anns.get(p));
        // validate (chain / duplicates) against the pre-turn log
        for (int s : seats) {
            Map<String, Object> a = bySeat.get(s);
            try {
                if ("BUILD".equals(a.get("action"))) {
                    Card c = CARDS.get(gs(a, "card_id"));
                    if (c == null) throw new IllegalArgumentException("unknown card " + a.get("card_id"));
                    Map<String, Object> cp = (Map<String, Object>) a.get("cost_paid");
                    boolean zero = cp == null || (gi(cp, "coins") == 0 && ((List<?>) cp.get("resources_bought")).isEmpty());
                    if (ps[s].built.contains(c.name)) throw new IllegalArgumentException("duplicate build of " + c.name);
                    if (zero && !c.cost.isEmpty() && !c.cost.equals("-") && !selfPays(s, c.cost)) {
                        boolean ok = false; for (String ch : c.chainFrom.split("\\|")) if (!ch.isEmpty() && ps[s].built.contains(ch.trim())) ok = true;
                        if (!ok) throw new IllegalArgumentException("zero-cost BUILD of " + c.name + " without chain_from satisfied");
                    }
                }
            } catch (Exception e) { bcastError("MALFORMED_MESSAGE", peerAt.get(s), "ACTION_ANNOUNCE violation: " + e.getMessage(), null); a.put("action", "DISCARD"); a.remove("cost_paid"); }
        }
        // (a) payments with the pre-turn tableaux
        for (int s : seats) {
            Map<String, Object> a = bySeat.get(s); if (!(a.get("cost_paid") instanceof Map)) continue;
            Map<String, Object> cp = (Map<String, Object>) a.get("cost_paid"); ps[s].coins -= gi(cp, "coins");
            for (Object o : (List<?>) cp.get("resources_bought")) {
                Map<String, Object> rb = (Map<String, Object>) o; int from = gi(rb, "from_seat");
                if (from >= 0 && from < ps.length) ps[from].coins += gi(rb, "qty") * priceFor(s, from, gs(rb, "resource"));
            }
        }
        // (b) add structures, wonder stages, discards
        for (int s : seats) {
            Map<String, Object> a = bySeat.get(s); String act = String.valueOf(a.get("action"));
            if (act.equals("BUILD")) ps[s].built.add(gs(a, "card_id")); else if (act.equals("WONDER_STAGE")) { if (ps[s].stages < ps[s].board.stages.size()) ps[s].stages++; } else ps[s].coins += 3;
        }
        // (c) coin effects (counts include all this turn's builds)
        for (int s : seats) {
            Map<String, Object> a = bySeat.get(s); String act = String.valueOf(a.get("action")); String eff = null;
            if (act.equals("BUILD")) eff = CARDS.get(gs(a, "card_id")).effects; else if (act.equals("WONDER_STAGE")) eff = ps[s].board.stages.get(ps[s].stages - 1).effects;
            if (eff == null) continue;
            for (String[] e : effects(eff)) {
                if (e[0].equals("coins")) ps[s].coins += Integer.parseInt(e[1]);
                else if (e[0].equals("coins_per")) ps[s].coins += Integer.parseInt(e[3]) * count(s, e[1], e[2]);
            }
        }
        StringBuilder sb = new StringBuilder("Turn " + curAge + "/" + curTurn + " public log:");
        for (int s : seats) sb.append(" [P").append(peerAt.get(s)).append(' ').append(bySeat.get(s).get("action")).append(bySeat.get(s).containsKey("card_id") ? " " + bySeat.get(s).get("card_id") : "").append(']');
        log(sb.toString() + "  my coins=" + ps[mySeat].coins);
    }

    /** True if the seat's own production (no trading, no coins) covers the cost, so a zero cost_paid is legitimate. */
    boolean selfPays(int seat, String cost) {
        int[] cc = new int[1]; Map<String, Integer> need = needOf(cost, cc); if (cc[0] > 0) return false;
        PS p = ps[seat]; Map<String, Integer> have = new HashMap<>(); have.put(p.board.start, 1); List<String[]> ch = new ArrayList<>();
        for (String[] e : allEffects(p)) { if (e[0].equals("res")) have.merge(e[1], e.length > 2 ? Integer.parseInt(e[2]) : 1, Integer::sum); else if (e[0].equals("rc")) ch.add(e[1].split("/")); }
        return cover(ch, 0, have, need);
    }
    boolean cover(List<String[]> ch, int i, Map<String, Integer> have, Map<String, Integer> need) {
        if (i == ch.size()) { for (Map.Entry<String, Integer> e : need.entrySet()) if (have.getOrDefault(e.getKey(), 0) < e.getValue()) return false; return true; }
        for (String r : ch.get(i)) { have.merge(r, 1, Integer::sum); boolean ok = cover(ch, i + 1, have, need); have.merge(r, -1, Integer::sum); if (ok) return true; }
        return false;
    }

    // ================================================================ end of age (7.10)
    void ageEnd(int age) {
        int mine; synchronized (this) { mine = shields(ps[mySeat]); }
        bcast(AGE_END, map("age", age, "shields", mine));
        Set<Integer> others = liveOthers(); Predicate<Msg> f = m -> m.b.get("age") instanceof Number n && n.intValue() == age;
        await(AGE_END, others, f, T_TURN);
        for (int p : others) {
            if (!live.contains(p)) continue; Msg m = find(AGE_END, p, f);
            if (m == null) { log("P" + p + " sent no AGE_END"); continue; }
            int claimed = gi(m.b, "shields"), calc; synchronized (this) { calc = shields(ps[seatOf.get(p)]); }
            if (claimed != calc) { bcastError("AGE_MISMATCH", p, "claimed shields " + claimed + " vs computed " + calc, null); }
        }
        synchronized (this) {
            int pts = new int[] { 1, 3, 5 }[age - 1]; int k = ps.length;
            int[] sh = new int[k]; for (int s = 0; s < k; s++) sh[s] = shields(ps[s]);
            int[] delta = new int[k], loss = new int[k];
            for (int s = 0; s < k; s++) {
                if (!live.contains(peerAt.get(s))) continue;
                for (int dir : new int[] { -1, 1 }) {
                    int n = nb(s, dir); if (n < 0) continue;
                    if (sh[s] > sh[n]) delta[s] += pts; else if (sh[s] < sh[n]) { delta[s] -= 1; loss[s]++; }
                }
            }
            for (int s = 0; s < k; s++) { ps[s].tokens += delta[s]; ps[s].defeats += loss[s]; }
            log("Age " + age + " military: my shields=" + sh[mySeat] + ", tokens now " + ps[mySeat].tokens);
        }
    }

    // ================================================================ scoring (7.11)
    synchronized int[] score(int seat) {
        PS p = ps[seat]; int civ = 0, com = 0, gld = 0, wond = 0, t = 0, c = 0, g = 0, w = 0;
        for (String cn : p.built) {
            Card cd = CARDS.get(cn);
            for (String[] e : effects(cd.effects)) {
                int v = 0;
                if (e[0].equals("vp")) v = Integer.parseInt(e[1]); else if (e[0].equals("vp_per")) v = Integer.parseInt(e[3]) * count(seat, e[1], e[2]);
                else if (e[0].equals("sci")) { switch (e[1]) { case "TABLET" -> t++; case "COMPASS" -> c++; case "GEAR" -> g++; default -> w++; } }
                switch (cd.color) { case "BLUE" -> civ += v; case "YELLOW" -> com += v; case "PURPLE" -> gld += v; default -> { } }
            }
        }
        for (int i = 0; i < p.stages; i++) for (String[] e : effects(p.board.stages.get(i).effects)) {
            if (e[0].equals("vp")) wond += Integer.parseInt(e[1]); else if (e[0].equals("sci")) { switch (e[1]) { case "TABLET" -> t++; case "COMPASS" -> c++; case "GEAR" -> g++; default -> w++; } }
        }
        int sci = 0;
        for (int a = 0; a <= w; a++) for (int b = 0; a + b <= w; b++) {
            int tt = t + a, cc = c + b, gg = g + (w - a - b);
            sci = Math.max(sci, tt * tt + cc * cc + gg * gg + 7 * Math.min(tt, Math.min(cc, gg)));
        }
        int mil = p.tokens, tre = Math.floorDiv(p.coins, 3);
        return new int[] { mil, tre, wond, civ, sci, com, gld, mil + tre + wond + civ + sci + com + gld };
    }
    static final String[] CATS = { "military", "treasury", "wonder", "civilian", "scientific", "commercial", "guilds", "total" };

    void scoring() {
        int[] mine = score(mySeat); Map<String, Object> rep = new LinkedHashMap<>(); for (int i = 0; i < 8; i++) rep.put(CATS[i], mine[i]);
        bcast(SCORE_REPORT, rep);
        Set<Integer> others = liveOthers(); Set<Integer> got = await(SCORE_REPORT, others, m -> true, T_SCORE);
        boolean agree = true;
        for (int p : others) {
            if (!live.contains(p)) continue; Msg m = find(SCORE_REPORT, p, x -> true);
            if (m == null) { markDisc(p, "TIMEOUT (SCORE_REPORT)"); continue; }
            int[] exp = score(seatOf.get(p)); int sum = 0;
            for (int i = 0; i < 7; i++) { int v = gi(m.b, CATS[i]); sum += v; if (v != exp[i]) { agree = false; bcastError("SCORE_MISMATCH", p, CATS[i] + " reported " + v + " expected " + exp[i], null); } }
            if (gi(m.b, "total") != sum || sum != exp[7]) { agree = false; bcastError("SCORE_MISMATCH", p, "total reported " + gi(m.b, "total") + " expected " + exp[7], null); }
        }
        if (!agree) { log("Score disagreement: GAME_END withheld (see ERROR logs, disclose built-card lists to resolve)"); return; }
        List<Object> fs = new ArrayList<>(); int win = -1, bt = -1, bc = -1;
        for (int s = 0; s < ps.length; s++) {
            if (!live.contains(peerAt.get(s))) continue; int[] sc = score(s);
            fs.add(map("seat", s, "total", sc[7], "coins", ps[s].coins));
            if (sc[7] > bt || (sc[7] == bt && ps[s].coins > bc)) { bt = sc[7]; bc = ps[s].coins; win = s; }
        }
        bcast(GAME_END, map("winner_seat", win, "final_scores", fs));   // exactly once
        System.out.println("\n================ FINAL SCORES ================");
        for (int s = 0; s < ps.length; s++) if (live.contains(peerAt.get(s))) { int[] sc = score(s); System.out.println("Seat " + s + " P" + peerAt.get(s) + " " + nameOf(peerAt.get(s)) + " (" + ps[s].board.name + "): " + Arrays.toString(Arrays.copyOf(sc, 7)) + " total=" + sc[7] + " coins=" + ps[s].coins); }
        System.out.println("Winner: seat " + win + " (P" + peerAt.get(win) + ")");
        await(GAME_END, liveOthers(), m -> true, T_SCORE);
        long end = now() + 3000;
        while (now() < end) { boolean idle = true; for (Chan c : chans.values()) synchronized (c) { if (!c.infl.isEmpty() && !c.failed) idle = false; } if (idle) break; sleep(50); }
    }

    // ================================================================ misc threads
    void heartbeat() {
        while (running) {
            sleep(2000);
            if (!helloDone) continue;
            for (int pid : liveOthers()) sendUnrel(pid, PING, map("sent_at_ms", now()));
        }
    }
    void stdin() {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(System.in))) {
            String l;
            while ((l = br.readLine()) != null) {
                l = l.trim(); if (l.isEmpty()) continue;
                if (l.startsWith("/")) {
                    String[] t = l.split("\\s+", 3);
                    switch (t[0]) {
                        case "/verbose" -> { String arg = t.length > 1 ? t[1].toLowerCase() : ""; verbose = arg.equals("on") ? true : arg.equals("off") ? false : !verbose; log("VERBOSE MODE " + (verbose ? "ON" : "OFF")); }
                        case "/quit" -> { bcast(DISCONNECT, map("reason", "USER_QUIT")); sleep(300); System.exit(0); }
                        case "/hand" -> log("hand: " + hand);
                        case "/dm" -> { if (!helloDone || t.length < 3) log("usage: /dm <peer_id> <text> (after channels are up)"); else sendRel(Integer.parseInt(t[1]), DIRECT_MESSAGE, map("text", t[2])); }
                        case "/gm" -> { String txt = l.length() > 4 ? l.substring(4) : ""; if (!helloDone) log("chat unavailable before channels are up"); else bcast(GROUP_MESSAGE, map("text", txt)); }
                        default -> log("unknown command");
                    }
                } else cmdQ.offer(l);
            }
        } catch (IOException e) { }
    }

    // ================================================================ main
    void run() throws Exception {
        loadData(cardsFile, boardsFile);
        sid = Arrays.copyOf(sha(u8(room)), 16); myLobbyId = randHex(16);
        gsock = new DatagramSocket(null); gsock.setReuseAddress(false); gsock.bind(new InetSocketAddress(gamePort)); gamePort = gsock.getLocalPort();
        log("Peer '" + name + "' game socket " + host + ":" + gamePort + (verbose ? "  [VERBOSE ON]" : ""));
        for (Runnable r : new Runnable[] { this::rxLoop, this::timerLoop, this::stdin, this::heartbeat }) { Thread t = new Thread(r); t.setDaemon(true); t.start(); }
        lobby(); hello(); seedPhase();
        for (int age = 1; age <= 3; age++) {
            curAge = age; curTurn = 0;
            List<String> d = decks.get(age - 1); int k = ps.length;
            hand = new ArrayList<>(d.subList(Math.min(d.size(), 7 * mySeat), Math.min(d.size(), 7 * mySeat + 7)));
            log("=== AGE " + age + " dealt ===");
            for (int turn = 1; turn <= 6; turn++) draftTurn(age, turn);
            ageEnd(age);
        }
        curAge = 4; scoring(); running = false;
        log("Game over."); System.exit(0);
    }

    public static void main(String[] a) throws Exception {
        Peer7WD p = new Peer7WD(); boolean noPrompt = false;
        for (int i = 0; i < a.length; i++) {
            switch (a[i]) {
                case "--name" -> p.name = a[++i]; case "--room" -> p.room = a[++i]; case "--host" -> p.host = a[++i];
                case "--port" -> p.gamePort = Integer.parseInt(a[++i]); case "--lobby-port" -> p.lobbyPort = Integer.parseInt(a[++i]);
                case "--bcast" -> p.bcast = a[++i]; case "--cards" -> p.cardsFile = a[++i]; case "--boards" -> p.boardsFile = a[++i];
                case "-v", "--verbose" -> p.verbose = true; case "--auto" -> p.auto = true; case "--no-prompt" -> noPrompt = true; case "--both-sides" -> p.bothSides = true;
                case "--turn-timeout" -> T_TURN = Long.parseLong(a[++i]) * 1000; case "--lobby-timeout" -> T_LOBBY = Long.parseLong(a[++i]) * 1000;
                default -> { System.err.println("unknown arg " + a[i]); System.exit(64); }
            }
        }
        if (!p.verbose && !noPrompt) {
            System.out.print("Enable VERBOSE mode (print every message sent/received)? [y/N]: "); System.out.flush();
            String ans = new BufferedReader(new InputStreamReader(System.in)).readLine();
            p.verbose = ans != null && ans.trim().toLowerCase().startsWith("y");
        }
        System.out.println("VERBOSE MODE " + (p.verbose ? "ON" : "OFF") + "  (toggle anytime with /verbose, /verbose on, /verbose off)");
        try { p.run(); } catch (IllegalStateException e) { System.out.println("Lobby ended: " + e.getMessage()); System.exit(1); }
    }
}
