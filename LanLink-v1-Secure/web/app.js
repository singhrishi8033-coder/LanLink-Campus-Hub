(() => {
  "use strict";
  // Session token lives in sessionStorage-like localStorage; it is only ever sent in the Authorization header.
  const TOKEN_KEY = "lanlink_v11_token";
  const safeGet = (k) => { try { return localStorage.getItem(k); } catch (_) { return null; } };
  const safeSet = (k, v) => { try { localStorage.setItem(k, v); } catch (_) {} };
  const safeDel = (k) => { try { localStorage.removeItem(k); } catch (_) {} };

  let token = safeGet(TOKEN_KEY) || "";
  let me = null;
  let activeRoom = (new URLSearchParams(location.search).get("room") || "general").toLowerCase();
  let rooms = [];
  let replySnippet = "";
  let eventVersion = 0;
  let isRegisterMode = false;
  let inviteRequired = false;
  let openTrayMsgId = null;
  let selectedBg = safeGet("lanlink_chat_bg") || "auto";
  let currentTab = "chat";
  let pollRunning = false;
  let searchTimer = null;
  let lastAudit = [];
  const thumbCache = new Map(); // file name -> blob URL

  const GENZ_REACTIONS = [
    ["fire", "🔥"], ["skull", "💀"], ["sob", "😭"], ["heart", "❤️"],
    ["100", "💯"], ["salute", "🫡"], ["mind", "🤯"], ["zap", "⚡"],
    ["eyes", "👀"], ["party", "🎉"]
  ];
  const EMOJI_MAP = Object.fromEntries(GENZ_REACTIONS);
  const EDIT_WINDOW_MS = 15 * 60 * 1000;

  if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost")) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const initials = (name) => (name || "?").trim().split(/\s+/).map((p) => p[0]).join("").toUpperCase().slice(0, 2);
  const isStaff = () => !!me && (me.role === "ADMIN" || me.role === "MODERATOR");
  const jsonHeaders = { "Content-Type": "application/json" };

  // ---------------------------------------------------------------- API helper
  class ApiError extends Error {
    constructor(message, status, code) { super(message); this.status = status; this.code = code || ""; }
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (token) headers["Authorization"] = "Bearer " + token;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new ApiError(data.error || res.statusText || "Request failed", res.status, data.code);
      if (res.status === 401 && err.code === "AUTH" && token) { sessionExpired(); }
      if (err.code === "PASSWORD_CHANGE_REQUIRED") { openPwModal(true); }
      throw err;
    }
    return data;
  }
  const post = (url, body) => api(url, { method: "POST", headers: jsonHeaders, body: JSON.stringify(body || {}) });

  function sessionExpired() {
    token = ""; me = null; safeDel(TOKEN_KEY);
    location.reload();
  }

  // ---------------------------------------------------------------- appearance
  function applyChatBackground() {
    const feed = $("chatFeed");
    feed.className = "chat-feed";
    if (selectedBg === "auto") {
      if (activeRoom === "study") feed.classList.add("bg-room-study");
      else if (activeRoom === "help") feed.classList.add("bg-room-help");
      else feed.classList.add("bg-room-general");
    } else {
      feed.classList.add("bg-" + selectedBg);
    }
    document.querySelectorAll(".bg-swatch").forEach((b) => b.classList.toggle("selected", b.dataset.bg === selectedBg));
  }
  $("bgPickerBtn").onclick = () => {
    const bar = $("bgPickerBar");
    bar.style.display = bar.style.display === "none" ? "flex" : "none";
  };
  document.querySelectorAll(".bg-swatch").forEach((b) => {
    b.onclick = () => { selectedBg = b.dataset.bg; safeSet("lanlink_chat_bg", selectedBg); applyChatBackground(); };
  });
  // ---------------------------------------------------------------- themes
  function renderThemes() {
    const grid = $("themeGrid");
    grid.textContent = "";
    const cur = window.LanLinkThemes.currentId();
    window.LanLinkThemes.all().forEach((t) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "theme-card" + (t.id === cur ? " active" : "");
      const sw = document.createElement("div");
      sw.className = "sw";
      sw.style.background = (t.vars && t.vars.grad) || "linear-gradient(135deg,#6366f1,#a855f7,#ec4899)";
      if (t.vars && t.vars.bg) sw.style.borderBottom = "10px solid " + t.vars.bg;
      const nm = document.createElement("span");
      nm.className = "nm";
      nm.textContent = t.name;
      b.append(sw, nm);
      if (t.custom) {
        const del = document.createElement("span");
        del.className = "del";
        del.textContent = "Delete";
        del.onclick = (ev) => { ev.stopPropagation(); window.LanLinkThemes.remove(t.id); renderThemes(); };
        nm.appendChild(del);
      }
      b.onclick = () => { window.LanLinkThemes.select(t.id); renderThemes(); };
      grid.appendChild(b);
    });
  }
  $("themeBtn").onclick = () => { $("themeMsg").textContent = ""; renderThemes(); $("themeModal").style.display = "flex"; };
  $("closeThemeBtn").onclick = () => { $("themeModal").style.display = "none"; };
  $("themeUploadBtn").onclick = () => $("themeFile").click();
  $("themeFile").onchange = async (e) => {
    const f = e.target.files[0];
    e.target.value = "";
    if (!f) return;
    const msg = $("themeMsg");
    if (f.size > 8192) { msg.style.color = "var(--red)"; msg.textContent = "Theme file is too large (max 8 KB)."; return; }
    const r = window.LanLinkThemes.importText(await f.text());
    if (r.ok) { window.LanLinkThemes.select(r.id); msg.style.color = "var(--green)"; msg.textContent = "Applied theme: " + r.name; renderThemes(); }
    else { msg.style.color = "var(--red)"; msg.textContent = r.error; }
  };
  $("themeTemplateBtn").onclick = () => {
    const url = URL.createObjectURL(new Blob([window.LanLinkThemes.template()], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url; a.download = "lanlink-theme-template.json";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  // ---------------------------------------------------------------- auth
  function setAuthMode(register) {
    isRegisterMode = register;
    $("showRegisterBtn").classList.toggle("active", register);
    $("showLoginBtn").classList.toggle("active", !register);
    $("nameField").style.display = register ? "flex" : "none";
    $("inviteField").style.display = (register && inviteRequired) ? "flex" : "none";
    $("authSubmitBtn").textContent = register ? "Create Student Account" : "Sign In";
    $("authError").textContent = "";
  }
  $("showLoginBtn").onclick = () => setAuthMode(false);
  $("showRegisterBtn").onclick = () => setAuthMode(true);

  $("authForm").onsubmit = async (e) => {
    e.preventDefault();
    const errBox = $("authError");
    errBox.textContent = "";
    const rollNumber = $("rollInput").value.trim();
    const password = $("passInput").value;
    const payload = { rollNumber, password };
    if (isRegisterMode) {
      payload.displayName = $("nameInput").value.trim();
      payload.invite = $("inviteInput").value.trim();
    }
    const otp = $("otpInput").value.trim();
    if (otp) payload.otp = otp;
    try {
      const res = await post(isRegisterMode ? "/api/auth/register" : "/api/auth/login", payload);
      token = res.token; me = res.user;
      safeSet(TOKEN_KEY, token);
      $("passInput").value = ""; $("otpInput").value = "";
      enterApp();
    } catch (err) {
      if (err.code === "OTP_REQUIRED") {
        $("otpField").style.display = "flex";
        $("otpInput").focus();
      }
      errBox.textContent = err.message;
    }
  };

  $("logoutBtn").onclick = async () => {
    try { await post("/api/auth/logout"); } catch (_) {}
    token = ""; me = null; safeDel(TOKEN_KEY);
    location.reload();
  };

  // ---------------------------------------------------------------- tabs
  function switchTab(tabName) {
    currentTab = tabName;
    document.querySelectorAll(".nav-tab, .bnav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    $("view-" + tabName).classList.add("active");
    if (tabName === "admin") loadAdmin();
    if (tabName === "polls") loadPolls().catch(() => {});
    if (tabName === "chat") markRoomSeen();
  }
  document.querySelectorAll(".nav-tab, .bnav-btn").forEach((b) => { b.onclick = () => switchTab(b.dataset.tab); });

  // ---------------------------------------------------------------- QR share
  $("openQrBtn").onclick = () => {
    const isLocal = (location.hostname === "localhost" || location.hostname === "127.0.0.1");
    const shareBase = (isLocal && window._lanUrl) ? window._lanUrl : location.origin;
    const shareUrl = shareBase + "/?room=" + encodeURIComponent(activeRoom);
    $("qrUrlText").textContent = shareUrl;
    try { window.LanLinkQR.renderToCanvas($("qrCanvas"), shareUrl); } catch (_) {}
    $("qrModal").style.display = "flex";
  };
  $("closeQrBtn").onclick = () => { $("qrModal").style.display = "none"; };
  $("closeImgBtn").onclick = () => { $("imgModal").style.display = "none"; };

  // ---------------------------------------------------------------- unread tracking
  const seenKey = () => "lanlink_seen_" + (me ? me.rollNumber : "x");
  function loadSeen() { try { return JSON.parse(safeGet(seenKey()) || "{}") || {}; } catch (_) { return {}; } }
  function saveSeen(m) { safeSet(seenKey(), JSON.stringify(m)); }

  function updateTitleBadge() {
    const total = rooms.reduce((n, r) => n + (r.unread || 0), 0);
    document.title = (total > 0 ? "(" + total + ") " : "") + "LanLink";
    const b = $("chatBadge");
    const others = rooms.filter((r) => r.roomId !== activeRoom).reduce((n, r) => n + (r.unread || 0), 0);
    b.style.display = others > 0 ? "inline-block" : "none";
    b.textContent = others > 99 ? "99+" : String(others);
  }

  function markRoomSeen(maxId) {
    if (!me || currentTab !== "chat") return;
    const seen = loadSeen();
    const room = rooms.find((r) => r.roomId === activeRoom);
    const id = typeof maxId === "number" ? maxId : (room ? room.lastId : 0);
    if (id > (seen[activeRoom] || 0)) { seen[activeRoom] = id; saveSeen(seen); }
    if (room) { room.unread = 0; room.mentions = 0; renderRoomStrip(); updateTitleBadge(); }
  }

  // ---------------------------------------------------------------- rooms
  function renderRoomStrip() {
    const box = $("roomStories");
    box.innerHTML = rooms.map((r) => {
      const badge = r.mentions > 0 ? `<span class="badge mention-badge story-badge">@${r.mentions}</span>`
        : (r.unread > 0 ? `<span class="badge story-badge">${r.unread > 99 ? "99+" : r.unread}</span>` : "");
      const locked = r.isPrivate && !r.hasAccess;
      return `
      <div class="story-wrap">
        <button class="story-item ${r.roomId === activeRoom ? "active" : ""}" data-room="${esc(r.roomId)}" type="button">
          <div class="story-ring">${r.isPrivate ? (locked ? "🔒" : "🔓") : esc(r.roomId.slice(0, 2).toUpperCase())}</div>
          <span>#${esc(r.roomId)}</span>
        </button>${badge}
      </div>`;
    }).join("");
    box.querySelectorAll(".story-item").forEach((b) => { b.onclick = () => selectRoom(b.dataset.room); });
  }

  async function loadRooms() {
    const seen = loadSeen();
    const seenParam = Object.keys(seen).map((k) => k + ":" + seen[k]).join(",");
    const res = await api("/api/rooms?seen=" + encodeURIComponent(seenParam));
    rooms = res.rooms || [];
    // First time we see a room: start counting from now rather than flagging all history as unread.
    let changed = false;
    rooms.forEach((r) => {
      if (r.hasAccess && seen[r.roomId] === undefined) { seen[r.roomId] = r.lastId; changed = true; }
    });
    if (changed) saveSeen(seen);
    const act = rooms.find((r) => r.roomId === activeRoom);
    if (act && currentTab === "chat") { act.unread = 0; act.mentions = 0; }
    renderRoomStrip();
    updateTitleBadge();
  }

  async function selectRoom(roomId) {
    const info = rooms.find((r) => r.roomId === roomId);
    if (info && info.isPrivate && !info.hasAccess) {
      const pin = prompt("Room #" + roomId + " is PIN-protected. Enter PIN:");
      if (!pin) return;
      try { await post("/api/rooms/unlock", { roomId, pin }); } catch (err) { alert(err.message); return; }
    }
    activeRoom = roomId;
    openTrayMsgId = null;
    $("searchInput").value = "";
    $("activeRoomTitle").textContent = "#" + roomId;
    $("roomAvatar").textContent = (info && info.isPrivate) ? "🔒" : roomId.slice(0, 2).toUpperCase();
    $("chatInput").placeholder = "Message #" + roomId + "... (@name to mention)";
    $("pollRoomHint").textContent = "Posts in #" + roomId + ".";
    applyChatBackground();
    switchTab("chat");
    await loadRooms().catch(() => {});
    try {
      await loadMessages(true);
    } catch (err) {
      if (err.message === "PIN_REQUIRED") await loadRooms().catch(() => {});
      else alert(err.message);
    }
  }

  $("newRoomBtn").onclick = async () => {
    const roomId = prompt("New room name (letters/numbers/dash, e.g. cse-sem3):");
    if (!roomId) return;
    const pin = prompt("Optional PIN, 4-12 characters (leave blank for a public room):") || "";
    try {
      const r = await post("/api/rooms", { roomId, title: roomId, pin });
      if (pin) await post("/api/rooms/unlock", { roomId: r.room.roomId, pin }).catch(() => {});
      await loadRooms();
      await selectRoom(r.room.roomId);
    } catch (err) { alert(err.message); }
  };

  // ---------------------------------------------------------------- messages
  $("searchInput").oninput = () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => loadMessages(true).catch(() => {}), 300);
  };

  function renderContent(text) {
    // Escape FIRST, then decorate @mentions on the already-safe string.
    const safe = esc(text);
    const myRoll = me ? me.rollNumber.toLowerCase() : "";
    const myFirst = me ? (me.displayName || "").toLowerCase().split(" ")[0] : "";
    return safe.replace(/@([A-Za-z0-9._-]{2,32})/g, (m, name) => {
      const n = name.toLowerCase().replace(/[.\-_]+$/, "");
      const mine = n === myRoll || (myFirst.length >= 3 && n === myFirst);
      return `<span class="mention${mine ? " me" : ""}">@${name}</span>`;
    });
  }

  async function loadMessages(forceBottom) {
    const q = $("searchInput").value.trim();
    const url = q
      ? "/api/messages/search?room=" + encodeURIComponent(activeRoom) + "&q=" + encodeURIComponent(q)
      : "/api/messages?room=" + encodeURIComponent(activeRoom);
    const res = await api(url);
    const msgs = res.messages || [];
    $("chatCount").textContent = msgs.length + " messages · Live LAN Sync";
    const feed = $("chatFeed");
    const nearBottom = (feed.scrollHeight - feed.scrollTop - feed.clientHeight) < 80;
    const prevTop = feed.scrollTop;

    feed.innerHTML = msgs.map((m) => {
      const isSelf = me && m.senderRoll === me.rollNumber;
      const canDel = !m.deleted && (isSelf || isStaff());
      const canEdit = !m.deleted && isSelf && (Date.now() - m.timestamp) < EDIT_WINDOW_MS;
      const reacts = Object.entries(m.reactions || {}).filter(([, c]) => c > 0)
        .map(([k, c]) => `<button type="button" class="react-chip" data-react="${m.id}" data-emoji="${esc(k)}">${EMOJI_MAP[k] || esc(k)} ${c}</button>`).join("");
      const tray = (openTrayMsgId === String(m.id))
        ? `<div class="emoji-tray">${GENZ_REACTIONS.map(([k, em]) => `<button type="button" class="emoji-pick" data-react="${m.id}" data-emoji="${k}">${em}</button>`).join("")}</div>` : "";
      return `
        <div class="msg-row ${isSelf ? "self" : ""}">
          <div class="avatar-sm">${esc(initials(m.senderName))}</div>
          <div class="msg-bubble ${m.deleted ? "deleted" : ""}">
            <div class="msg-top">
              <strong>${esc(m.senderName)}</strong>
              <span>${esc(m.time)}${m.edited ? '<span class="edited-tag">edited</span>' : ""}${m.ttlLeftSec > 0 ? " · ⏱" + m.ttlLeftSec + "s" : ""}</span>
            </div>
            ${m.replyTo ? `<div class="msg-reply">${esc(m.replyTo)}</div>` : ""}
            <div>${renderContent(m.content)}</div>
            ${reacts ? `<div class="reaction-summary">${reacts}</div>` : ""}
            ${!m.deleted ? `
              <div class="msg-actions">
                <button type="button" class="act-btn" data-open-tray="${m.id}">+ 😊</button>
                <button type="button" class="act-btn" data-reply="${m.id}">Reply</button>
                ${canEdit ? `<button type="button" class="act-btn" data-edit="${m.id}">Edit</button>` : ""}
                ${canDel ? `<button type="button" class="act-btn del" data-del="${m.id}">Delete</button>` : ""}
              </div>${tray}` : ""}
          </div>
        </div>`;
    }).join("") || `<p class="muted" style="text-align:center;margin-top:60px;">Start the vibe in #${esc(activeRoom)} ✨</p>`;

    const byId = new Map(msgs.map((m) => [String(m.id), m]));
    feed.querySelectorAll("[data-open-tray]").forEach((b) => {
      b.onclick = () => { openTrayMsgId = (openTrayMsgId === b.dataset.openTray) ? null : b.dataset.openTray; loadMessages().catch(() => {}); };
    });
    feed.querySelectorAll("[data-react]").forEach((b) => {
      b.onclick = async () => {
        openTrayMsgId = null;
        try { await post("/api/messages/react", { id: b.dataset.react, emoji: b.dataset.emoji }); } catch (err) { alert(err.message); }
        loadMessages().catch(() => {});
      };
    });
    feed.querySelectorAll("[data-reply]").forEach((b) => {
      b.onclick = () => {
        const m = byId.get(b.dataset.reply);
        if (!m) return;
        replySnippet = m.senderName + ": " + m.content.slice(0, 60);
        $("replyText").textContent = "Replying to: " + replySnippet;
        $("replyBar").style.display = "flex";
        $("chatInput").focus();
      };
    });
    feed.querySelectorAll("[data-edit]").forEach((b) => {
      b.onclick = async () => {
        const m = byId.get(b.dataset.edit);
        if (!m) return;
        const next = prompt("Edit your message:", m.content);
        if (next === null || !next.trim() || next === m.content) return;
        try { await post("/api/messages/edit", { id: String(m.id), content: next.trim() }); } catch (err) { alert(err.message); }
        loadMessages().catch(() => {});
      };
    });
    feed.querySelectorAll("[data-del]").forEach((b) => {
      b.onclick = async () => {
        try { await post("/api/messages/delete", { id: b.dataset.del }); } catch (err) { alert(err.message); }
        loadMessages().catch(() => {});
      };
    });

    if (forceBottom || nearBottom) feed.scrollTop = feed.scrollHeight; else feed.scrollTop = prevTop;
    if (!q) {
      const maxId = msgs.reduce((n, m) => Math.max(n, m.id), 0);
      markRoomSeen(maxId);
    }
  }

  $("cancelReplyBtn").onclick = () => { replySnippet = ""; $("replyBar").style.display = "none"; };

  $("chatForm").onsubmit = async (e) => {
    e.preventDefault();
    const inp = $("chatInput");
    const content = inp.value.trim();
    if (!content) return;
    try {
      await post("/api/messages", { roomId: activeRoom, content, replyTo: replySnippet, ttl: $("ttlSelect").value });
      inp.value = ""; replySnippet = "";
      $("replyBar").style.display = "none";
      await loadMessages(true);
    } catch (err) { alert(err.message); }
  };

  // ---------------------------------------------------------------- notices
  async function loadNotices() {
    const res = await api("/api/notices");
    $("noticeList").innerHTML = (res.notices || []).map((n) => `
      <div class="item-row ${esc(n.priority)}">
        <div>
          <strong>${n.pinned ? "📌 " : ""}${esc(n.title)}</strong>
          <p style="margin:4px 0;">${renderContent(n.content)}</p>
          <span class="muted">${esc(n.senderName)} (${esc(n.senderRoll)}) • ${esc(n.time)}</span>
        </div>
      </div>`).join("") || `<p class="muted">No campus pulse notices yet.</p>`;
  }
  $("noticeForm").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await post("/api/notices", {
        title: $("noticeTitle").value.trim(), content: $("noticeContent").value.trim(), priority: $("noticePriority").value
      });
      $("noticeTitle").value = ""; $("noticeContent").value = "";
      loadNotices();
    } catch (err) { alert(err.message); }
  };

  // ---------------------------------------------------------------- polls
  async function loadPolls() {
    $("pollListTitle").textContent = "Polls in #" + activeRoom;
    let res;
    try { res = await api("/api/polls?room=" + encodeURIComponent(activeRoom)); }
    catch (err) { $("pollList").innerHTML = `<p class="muted">${esc(err.message === "PIN_REQUIRED" ? "Unlock this room to see its polls." : err.message)}</p>`; return; }
    const polls = res.polls || [];
    $("pollList").innerHTML = polls.map((p) => {
      const total = p.total || 0;
      const opts = p.options.map((o, i) => {
        const c = p.counts[i] || 0;
        const pct = total ? Math.round((c * 100) / total) : 0;
        return `<button type="button" class="poll-opt ${p.myVote === i ? "mine" : ""}" data-vote="${p.id}" data-opt="${i}" ${p.closed ? "disabled" : ""}>
          <span class="bar" style="width:${pct}%"></span>
          <span class="lbl"><span>${p.myVote === i ? "✓ " : ""}${esc(o)}</span><span>${c} · ${pct}%</span></span></button>`;
      }).join("");
      const canClose = !p.closed && me && (p.creatorRoll === me.rollNumber || isStaff());
      return `<div class="poll-card">
        <strong>${esc(p.question)}</strong>${p.closed ? ' <span class="muted">(closed)</span>' : ""}
        ${opts}
        <div class="row-flex" style="margin-top:8px;"><span class="muted">${total} vote${total === 1 ? "" : "s"}</span>
        ${canClose ? `<button type="button" class="btn-mini" data-closepoll="${p.id}">Close poll</button>` : ""}</div>
      </div>`;
    }).join("") || `<p class="muted">No polls in this room yet. Create one!</p>`;
    $("pollList").querySelectorAll("[data-vote]").forEach((b) => {
      b.onclick = async () => {
        try { await post("/api/polls/vote", { id: b.dataset.vote, option: b.dataset.opt }); } catch (err) { alert(err.message); }
        loadPolls();
      };
    });
    $("pollList").querySelectorAll("[data-closepoll]").forEach((b) => {
      b.onclick = async () => {
        try { await post("/api/polls/close", { id: b.dataset.closepoll }); } catch (err) { alert(err.message); }
        loadPolls();
      };
    });
  }

  async function createPoll(question, options) {
    $("pollError").textContent = "";
    try {
      await post("/api/polls", { roomId: activeRoom, question, options });
      $("pollQuestion").value = ""; $("pollOptions").value = "";
      await loadPolls();
    } catch (err) { $("pollError").textContent = err.message; }
  }
  $("pollForm").onsubmit = (e) => {
    e.preventDefault();
    createPoll($("pollQuestion").value.trim(), $("pollOptions").value.split("\n").map((s) => s.trim()).filter(Boolean).join("\n"));
  };
  $("quickRsvpBtn").onclick = () => {
    const q = $("pollQuestion").value.trim() || "Are you coming?";
    createPoll(q, "Yes\nNo\nMaybe");
  };

  // ---------------------------------------------------------------- files
  async function getTicketUrl(name) {
    const t = await post("/api/files/ticket", { name });
    return "/api/files/download?ticket=" + encodeURIComponent(t.ticket);
  }

  async function downloadFile(name) {
    try {
      const url = await getTicketUrl(name);
      const a = document.createElement("a");
      a.href = url; a.download = name; a.rel = "noopener";
      document.body.appendChild(a); a.click(); a.remove();
    } catch (err) { alert(err.message); }
  }

  async function loadThumb(img, name) {
    try {
      if (!thumbCache.has(name)) {
        const url = await getTicketUrl(name);
        const r = await fetch(url);
        if (!r.ok) return;
        thumbCache.set(name, URL.createObjectURL(await r.blob()));
      }
      img.src = thumbCache.get(name);
      img.onclick = () => { $("imgPreviewFull").src = img.src; $("imgModal").style.display = "flex"; };
    } catch (_) {}
  }

  async function loadFiles() {
    const res = await api("/api/files");
    const list = res.files || [];
    const live = new Set(list.map((f) => f.name));
    for (const [k, u] of thumbCache) { if (!live.has(k)) { URL.revokeObjectURL(u); thumbCache.delete(k); } }
    $("fileList").innerHTML = list.map((f) => {
      const isImg = /\.(png|jpe?g|gif|webp)$/i.test(f.name) && f.sizeBytes <= 8 * 1048576;
      return `
        <div class="file-card">
          ${isImg ? `<img class="thumb" data-thumb="${esc(f.name)}" alt="${esc(f.name)}" ${thumbCache.has(f.name) ? `src="${thumbCache.get(f.name)}"` : ""}>` : ""}
          <strong style="word-break:break-all;">${esc(f.name)}</strong>
          <div class="muted" style="margin:4px 0 10px;">${esc(f.sizeFormatted)} • ${esc(f.uploaderName)} • ${f.hoursLeft}h left</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn-mini" data-dl="${esc(f.name)}">Download</button>
            ${(isStaff() || (me && f.uploaderRoll === me.rollNumber)) ? `<button type="button" class="btn-mini" style="color:#fca5a5;" data-delfile="${esc(f.name)}">Delete</button>` : ""}
          </div>
        </div>`;
    }).join("") || `<p class="muted">No shared files yet.</p>`;
    if (res.quotaBytes) {
      $("uploadStatus").dataset.quota = "1";
      if (!uploadBusy) $("uploadStatus").textContent = "Your storage: " + fmtBytes(res.usedBytes) + " of " + fmtBytes(res.quotaBytes) + " used";
    }
    const fl = $("fileList");
    fl.querySelectorAll("[data-dl]").forEach((b) => { b.onclick = () => downloadFile(b.dataset.dl); });
    fl.querySelectorAll("[data-delfile]").forEach((b) => {
      b.onclick = async () => {
        if (!confirm("Delete " + b.dataset.delfile + "?")) return;
        try { await post("/api/files/delete", { name: b.dataset.delfile }); } catch (err) { alert(err.message); }
        loadFiles();
      };
    });
    let n = 0;
    fl.querySelectorAll("img[data-thumb]").forEach((im) => {
      if (im.getAttribute("src")) { im.onclick = () => { $("imgPreviewFull").src = im.src; $("imgModal").style.display = "flex"; }; return; }
      if (n++ < 12) loadThumb(im, im.dataset.thumb);
    });
  }

  function fmtBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }
  const MAX_UPLOAD = 1073741824;

  let uploadBusy = false;
  function uploadOne(file, idx, total) {
    return new Promise((resolve) => {
      const st = $("uploadStatus"), bar = $("uploadBar");
      const xhr = new XMLHttpRequest();
      const ttl = $("fileTtl").value;
      if (file.size > MAX_UPLOAD) { st.textContent = "Blocked: " + file.name + " is larger than the 1 GB limit."; resolve(false); return; }
      if (file.size === 0) { st.textContent = "Blocked: " + file.name + " is empty."; resolve(false); return; }
      xhr.open("POST", "/api/files?name=" + encodeURIComponent(file.name) + "&ttl=" + encodeURIComponent(ttl));
      xhr.setRequestHeader("Authorization", "Bearer " + token);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      const label = (total > 1 ? "(" + idx + "/" + total + ") " : "") + file.name;
      xhr.upload.onprogress = (ev) => {
        if (!ev.lengthComputable) return;
        const pct = Math.round((ev.loaded * 100) / ev.total);
        bar.style.width = pct + "%";
        st.textContent = "Uploading " + label + " — " + pct + "%" + (pct >= 100 ? " (encrypting…)" : "");
      };
      xhr.onload = () => {
        let data = {};
        try { data = JSON.parse(xhr.responseText); } catch (_) {}
        if (xhr.status >= 200 && xhr.status < 300) { st.textContent = "Encrypted & shared " + file.name + " (AES-256-GCM)"; resolve(true); }
        else { st.textContent = "Blocked: " + (data.error || xhr.statusText); resolve(false); }
      };
      xhr.onerror = () => { st.textContent = "Upload failed: network error."; resolve(false); };
      xhr.send(file);
    });
  }

  async function uploadFiles(fileList) {
    if (uploadBusy) return;
    const files = Array.from(fileList);
    if (!files.length) return;
    uploadBusy = true;
    $("uploadProgress").style.display = "block";
    for (let i = 0; i < files.length; i++) {
      $("uploadBar").style.width = "0%";
      await uploadOne(files[i], i + 1, files.length);
    }
    uploadBusy = false;
    $("fileInput").value = "";
    setTimeout(() => { $("uploadProgress").style.display = "none"; }, 1200);
    loadFiles().catch(() => {});
  }
  $("chooseFileBtn").onclick = () => $("fileInput").click();
  $("fileInput").onchange = () => uploadFiles($("fileInput").files);

  const dz = $("dropZone");
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add("drag"); }));
  ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove("drag"); }));
  dz.addEventListener("drop", (e) => { if (e.dataTransfer && e.dataTransfer.files) uploadFiles(e.dataTransfer.files); });
  // Don't let a missed drop navigate the page away to the dropped file.
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  // ---------------------------------------------------------------- admin dashboard
  function fmtAgo(ms) {
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    return Math.round(s / 3600) + "h ago";
  }
  function fmtSecs(s) { return s >= 60 ? Math.ceil(s / 60) + " min" : s + " s"; }

  function renderAudit() {
    const f = ($("auditFilter").value || "").toLowerCase();
    const lines = f ? lastAudit.filter((l) => l.toLowerCase().includes(f)) : lastAudit;
    $("auditBox").textContent = lines.join("\n") || "No matching audit events.";
  }
  $("auditFilter").oninput = renderAudit;

  $("auditCsvBtn").onclick = () => {
    const f = ($("auditFilter").value || "").toLowerCase();
    const rows = (f ? lastAudit.filter((l) => l.toLowerCase().includes(f)) : lastAudit)
      .map((l) => l.split("|").map((c) => {
        // Neutralise spreadsheet formula injection as well as CSV quoting.
        let v = c.trim();
        if (/^[=+\-@]/.test(v)) v = "'" + v;
        return '"' + v.replace(/"/g, '""') + '"';
      }).join(","));
    const blob = new Blob([rows.join("\r\n")], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "lanlink-audit.csv";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  };

  async function adminAction(path, body) {
    try { await post("/api/admin/" + path, body); } catch (err) { alert(err.message); }
    loadAdmin();
  }

  function renderIntegrity(i) {
    const b = $("integrityBanner");
    if (!i) { b.className = "integrity-banner"; b.textContent = "Integrity unknown."; return; }
    b.className = "integrity-banner " + (i.valid ? "ok" : "bad");
    b.textContent = i.valid
      ? "✔ Audit chain intact — " + i.entriesChecked + " entries verified (HMAC-keyed, head anchored)."
      : "✖ AUDIT TAMPERING DETECTED: " + (i.reason || "chain broken") + (i.tamperedLine > 0 ? " (line " + i.tamperedLine + ")" : "");
  }

  async function loadAdmin() {
    if (!isStaff()) return;
    try {
      const [users, audit, sec] = await Promise.all([api("/api/users"), api("/api/admin/audit"), api("/api/admin/security")]);
      const isAdmin = me.role === "ADMIN";
      $("userList").innerHTML = (users.users || []).map((u) => {
        const prot = u.role === "ADMIN";
        return `<div class="item-row"><div class="row-flex">
          <div><strong>${esc(u.displayName)}</strong> (${esc(u.rollNumber)}) · ${esc(u.role)}${u.muted ? " · muted" : ""}${u.totpEnabled ? " · 2FA" : ""}</div>
          ${prot ? "" : `<div class="btns">
            <button class="btn-mini" data-mute="${esc(u.rollNumber)}" data-val="${!u.muted}">${u.muted ? "Unmute" : "Mute"}</button>
            ${isAdmin ? `<button class="btn-mini" data-role="${esc(u.rollNumber)}" data-newrole="${u.role === "MODERATOR" ? "MEMBER" : "MODERATOR"}">${u.role === "MODERATOR" ? "Demote" : "Promote"}</button>` : ""}
            ${isAdmin && u.totpEnabled ? `<button class="btn-mini" data-reset2fa="${esc(u.rollNumber)}">Reset 2FA</button>` : ""}
          </div>`}
        </div></div>`;
      }).join("");
      document.querySelectorAll("[data-mute]").forEach((b) => { b.onclick = () => adminAction("mute", { rollNumber: b.dataset.mute, muted: b.dataset.val }); });
      document.querySelectorAll("[data-role]").forEach((b) => { b.onclick = () => adminAction("role", { rollNumber: b.dataset.role, role: b.dataset.newrole }); });
      document.querySelectorAll("[data-reset2fa]").forEach((b) => {
        b.onclick = () => { if (confirm("Reset 2FA for " + b.dataset.reset2fa + "?")) adminAction("totp-reset", { rollNumber: b.dataset.reset2fa }); };
      });

      $("statsRow").innerHTML = [
        ["Members", sec.users], ["Active sessions", (sec.sessions || []).length], ["Locked", (sec.locked || []).length],
        ["2FA enabled", sec.totpEnabled], ["Audit entries", (audit.integrity || {}).entriesChecked || 0]
      ].map(([k, v]) => `<div class="stat"><b>${esc(v)}</b><span class="muted">${esc(k)}</span></div>`).join("");

      $("sessionList").innerHTML = (sec.sessions || []).map((s) => `
        <div class="item-row row-flex"><div><strong>${esc(s.rollNumber)}</strong><div class="muted">${esc(s.ip)} · active ${esc(fmtAgo(s.lastActiveAt))}</div></div>
        <button class="btn-mini" data-revoke="${esc(s.rollNumber)}">Revoke</button></div>`).join("") || `<p class="muted">No active sessions.</p>`;
      $("lockedList").innerHTML = (sec.locked || []).map((l) => `
        <div class="item-row row-flex"><div><strong>${esc(l.rollNumber)}</strong><div class="muted">from ${esc(l.ip)} · ${esc(fmtSecs(l.secondsLeft))} left</div></div>
        <button class="btn-mini" data-unlock="${esc(l.rollNumber)}">Unlock</button></div>`).join("") || `<p class="muted">No locked accounts.</p>`;
      $("failedList").innerHTML = (sec.failedByIp || []).map((f) => `
        <div class="item-row row-flex"><strong>${esc(f.ip)}</strong><span class="badge">${esc(f.count)}</span></div>`).join("") || `<p class="muted">No recent failures.</p>`;
      document.querySelectorAll("[data-revoke]").forEach((b) => { b.onclick = () => adminAction("revoke", { rollNumber: b.dataset.revoke }); });
      document.querySelectorAll("[data-unlock]").forEach((b) => { b.onclick = () => adminAction("unlock", { rollNumber: b.dataset.unlock }); });

      renderIntegrity(audit.integrity);
      lastAudit = audit.entries || [];
      renderAudit();
    } catch (err) {
      $("auditBox").textContent = err.message;
    }
  }
  $("verifyAuditBtn").onclick = () => loadAdmin();

  // ---------------------------------------------------------------- password + 2FA
  let pwForced = false;
  function openPwModal(forced) {
    pwForced = !!forced;
    $("pwTitle").textContent = forced ? "Set a New Password" : "Change Password";
    $("pwHint").textContent = forced ? "Your password is temporary. Choose a new one (min 8 characters) to continue."
                                     : "Choose a new password (min 8 characters).";
    $("pwCancel").style.display = forced ? "none" : "block";
    $("pwError").textContent = "";
    $("pwForm").reset();
    $("settingsModal").style.display = "none";
    $("pwModal").style.display = "flex";
  }
  $("pwCancel").onclick = () => { $("pwModal").style.display = "none"; };
  $("pwForm").onsubmit = async (e) => {
    e.preventDefault();
    const n1 = $("pwNew").value, n2 = $("pwNew2").value;
    if (n1 !== n2) { $("pwError").textContent = "New passwords do not match."; return; }
    try {
      await post("/api/auth/password", { oldPassword: $("pwOld").value, newPassword: n1 });
      $("pwModal").style.display = "none";
      if (pwForced || (me && me.mustChangePassword)) {
        me.mustChangePassword = false;
        pwForced = false;
        startData();
      } else alert("Password updated.");
    } catch (err) { $("pwError").textContent = err.message; }
  };
  $("changePwBtn").onclick = () => openPwModal(false);

  function renderTotpState() {
    const on = !!(me && me.totpEnabled);
    $("totpState").textContent = on ? "Two-factor authentication is ON." : "Two-factor authentication is OFF. Add an authenticator app (Google Authenticator, Aegis, etc.).";
    $("totpStartBtn").style.display = on ? "none" : "block";
    $("totpDisableBox").style.display = on ? "block" : "none";
    $("totpSetupBox").style.display = "none";
    $("settingsError").textContent = "";
  }
  $("settingsBtn").onclick = () => { renderTotpState(); $("settingsModal").style.display = "flex"; };
  $("closeSettingsBtn").onclick = () => { $("settingsModal").style.display = "none"; };
  $("totpStartBtn").onclick = async () => {
    try {
      const r = await post("/api/auth/totp/setup");
      // The QR generator holds up to 78 bytes, so use a compact URI (defaults: SHA1, 6 digits, 30 s).
      const uri = "otpauth://totp/LanLink:" + me.rollNumber + "?secret=" + r.secret;
      $("totpSecret").textContent = "Secret: " + r.secret;
      const canvas = $("totpCanvas");
      canvas.style.display = "";
      try { if (uri.length > 78) throw new Error("too long"); window.LanLinkQR.renderToCanvas(canvas, uri); }
      catch (_) { canvas.style.display = "none"; }
      $("totpSetupBox").style.display = "block";
      $("totpStartBtn").style.display = "none";
      $("totpCode").value = "";
    } catch (err) { $("settingsError").textContent = err.message; }
  };
  $("totpEnableBtn").onclick = async () => {
    try {
      await post("/api/auth/totp/enable", { code: $("totpCode").value.trim() });
      me.totpEnabled = true; renderTotpState();
    } catch (err) { $("settingsError").textContent = err.message; }
  };
  $("totpDisableBtn").onclick = async () => {
    try {
      await post("/api/auth/totp/disable", { password: $("totpDisPass").value, code: $("totpDisCode").value.trim() });
      me.totpEnabled = false; $("totpDisPass").value = ""; $("totpDisCode").value = ""; renderTotpState();
    } catch (err) { $("settingsError").textContent = err.message; }
  };

  // ---------------------------------------------------------------- realtime (scoped long-poll)
  async function refreshForScopes(scopes) {
    const all = !Array.isArray(scopes) || scopes.includes("all");
    const has = (s) => all || scopes.includes(s);
    const jobs = [];
    if (has("messages:" + activeRoom)) jobs.push(loadMessages().catch(() => {}));
    if (has("notices")) jobs.push(loadNotices().catch(() => {}));
    if (has("files")) jobs.push(loadFiles().catch(() => {}));
    if (has("polls:" + activeRoom) && currentTab === "polls") jobs.push(loadPolls().catch(() => {}));
    if (all || has("rooms") || scopes.some((s) => s.startsWith("messages:"))) jobs.push(loadRooms().catch(() => {}));
    if (currentTab === "admin" && all) jobs.push(loadAdmin());
    await Promise.all(jobs);
  }

  async function longPoll() {
    if (pollRunning) return;
    pollRunning = true;
    while (token && me) {
      try {
        const res = await api("/api/events?since=" + eventVersion);
        if (res.version !== eventVersion) {
          // A server restart resets the counter, so ANY difference (not just a bigger number) means "refresh".
          eventVersion = res.version;
          await refreshForScopes(res.scopes);
        }
      } catch (_) {
        await new Promise((r) => setTimeout(r, 2500));
      }
    }
    pollRunning = false;
  }

  // ---------------------------------------------------------------- app entry
  async function startData() {
    applyChatBackground();
    await loadRooms().catch(() => {});
    const info = rooms.find((r) => r.roomId === activeRoom);
    if (!info) activeRoom = "general";
    $("activeRoomTitle").textContent = "#" + activeRoom;
    await Promise.all([loadMessages(true).catch(() => {}), loadNotices().catch(() => {}), loadFiles().catch(() => {})]);
    longPoll();
  }

  function enterApp() {
    $("authOverlay").style.display = "none";
    $("appShell").style.display = "block";
    $("userBadge").textContent = me.displayName;
    if (isStaff()) {
      $("adminTabBtn").style.display = "inline-block";
      $("adminBnavBtn").style.display = "inline-block";
    }
    if (me.mustChangePassword) { openPwModal(true); return; }
    startData();
  }

  (async function boot() {
    try {
      const info = await fetch("/api/info").then((r) => r.json());
      window._lanUrl = info.lanUrl;
      inviteRequired = !!info.inviteRequired;
      $("hubTitle").textContent = info.hubName;
      $("authHubTitle").textContent = info.hubName;
      $("hubEndpoint").textContent = info.tls ? "Offline HTTPS Active" : "Offline LAN Connected";
      eventVersion = info.eventVersion || 0;
    } catch (_) {}
    if (token) {
      try {
        const r = await api("/api/auth/me");
        me = r.user;
        enterApp();
      } catch (_) {
        token = ""; safeDel(TOKEN_KEY);
      }
    }
  })();
})();
