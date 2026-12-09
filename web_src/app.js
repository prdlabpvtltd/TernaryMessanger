/**
 * TernaryMessanger (TM) Web Client Controller
 * Polygonal Research & Development Lab Pvt Ltd
 */

let currentUser = null;
let activeRecipient = null;
let activeRecipientInfo = null;
let activeChatType = "direct"; // "direct" or "group"
let currentSidebarTab = "chats"; // "chats" or "groups"
let ws = null;
let isRegisterMode = true;

let cachedContacts = [];
let cachedGroups = [];
let cachedRequests = [];
let userPollInterval = null;
let audioCtx = null;

// DOM Elements
const authModal = document.getElementById("auth-modal");
const authForm = document.getElementById("auth-form");
const authError = document.getElementById("auth-error");
const groupDisplayName = document.getElementById("group-display-name");
const authSwitchText = document.getElementById("auth-switch-text");
const btnToggleAuth = document.getElementById("btn-toggle-auth");
const btnAuthSubmit = document.getElementById("btn-auth-submit");
const tabRegister = document.getElementById("tab-register");
const tabLogin = document.getElementById("tab-login");

const appContainer = document.getElementById("app-container");
const myAvatar = document.getElementById("my-avatar");
const myName = document.getElementById("my-name");
const myUsername = document.getElementById("my-username");
const chatList = document.getElementById("chat-list");
const userSearchInput = document.getElementById("user-search-input");
const btnRefreshUsers = document.getElementById("btn-refresh-users");
const btnLogout = document.getElementById("btn-logout");

const tabChats = document.getElementById("tab-chats");
const tabGroups = document.getElementById("tab-groups");
const btnOpenNotifications = document.getElementById("btn-open-notifications");
const notificationsBadge = document.getElementById("notifications-badge");
const btnOpenAddContact = document.getElementById("btn-open-add-contact");
const btnOpenCreateGroup = document.getElementById("btn-open-create-group");

const sidebarBackdrop = document.getElementById("sidebar-backdrop");
const btnToggleDrawer = document.getElementById("btn-toggle-drawer");
const btnCloseDrawer = document.getElementById("btn-close-drawer");
const drawerUnreadBadge = document.getElementById("drawer-unread-badge");

const chatHeader = document.getElementById("chat-header");
const activeChatAvatar = document.getElementById("active-chat-avatar");
const activeChatName = document.getElementById("active-chat-name");
const activeChatStatus = document.getElementById("active-chat-status");
const btnStartCall = document.getElementById("btn-start-call");

const chatMessages = document.getElementById("chat-messages");
const chatInputBar = document.getElementById("chat-input-bar");
const messageInput = document.getElementById("message-input");
const btnSendMessage = document.getElementById("btn-send-message");
const fileInput = document.getElementById("file-input");
const btnAttachFile = document.getElementById("btn-attach-file");
const btnRecordVoice = document.getElementById("btn-record-voice");
const voiceRecordingBar = document.getElementById("voice-recording-bar");
const recordingTimer = document.getElementById("recording-timer");
const btnCancelVoice = document.getElementById("btn-cancel-voice");
const btnSendVoice = document.getElementById("btn-send-voice");

const securityModal = document.getElementById("security-modal");
const btnVerifySecurity = document.getElementById("btn-verify-security");
const btnCloseSecurity = document.getElementById("btn-close-security");
const modalFingerprint = document.getElementById("modal-fingerprint");

const invitationsModal = document.getElementById("invitations-modal");
const btnCloseInvitations = document.getElementById("btn-close-invitations");
const invitationsList = document.getElementById("invitations-list");

const addContactModal = document.getElementById("add-contact-modal");
const btnCloseAddContact = document.getElementById("btn-close-add-contact");
const contactSearchInput = document.getElementById("contact-search-input");
const btnSearchContact = document.getElementById("btn-search-contact");
const searchResultsList = document.getElementById("search-results-list");

const createGroupModal = document.getElementById("create-group-modal");
const btnCloseCreateGroup = document.getElementById("btn-close-create-group");
const groupNameInput = document.getElementById("group-name-input");
const groupContactsSelector = document.getElementById("group-contacts-selector");
const btnSubmitCreateGroup = document.getElementById("btn-submit-create-group");

// Call & Audio Stream Elements
const incomingCallModal = document.getElementById("incoming-call-modal");
const incomingCallAvatar = document.getElementById("incoming-call-avatar");
const incomingCallName = document.getElementById("incoming-call-name");
const btnDeclineCall = document.getElementById("btn-decline-call");
const btnAcceptCall = document.getElementById("btn-accept-call");
const activeCallBar = document.getElementById("active-call-bar");
const activeCallPeerName = document.getElementById("active-call-peer-name");
const activeCallTimer = document.getElementById("active-call-timer");
const btnToggleMic = document.getElementById("btn-toggle-mic");
const btnHangupCall = document.getElementById("btn-hangup-call");
const remoteAudio = document.getElementById("remote-audio");

// Single-Session Lockout
const sessionTerminatedModal = document.getElementById("session-terminated-modal");
const btnRelogin = document.getElementById("btn-relogin");

// =========================================================================
// AUDIO & WEB NOTIFICATIONS
// =========================================================================
function playChime(freq1 = 587.33, freq2 = 880, duration = 0.15) {
    try {
        if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        if (audioCtx.state === "suspended") audioCtx.resume();
        const now = audioCtx.currentTime;
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.type = "sine";
        osc.frequency.setValueAtTime(freq1, now);
        osc.frequency.exponentialRampToValueAtTime(freq2, now + duration * 0.5);
        gain.gain.setValueAtTime(0.12, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + duration);
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start(now);
        osc.stop(now + duration);
    } catch (e) {}
}

function playMessageChime() { playChime(659.25, 987.77, 0.18); }
function playInviteChime() { playChime(440, 880, 0.35); }

let ringtoneInterval = null;
function playRingtone() {
    if (ringtoneInterval) return;
    ringtoneInterval = setInterval(() => {
        playChime(523.25, 659.25, 0.4);
    }, 1800);
    playChime(523.25, 659.25, 0.4);
}
function stopRingtone() {
    if (ringtoneInterval) {
        clearInterval(ringtoneInterval);
        ringtoneInterval = null;
    }
}

function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// Client-Side Zero-Knowledge File Encryption (AES-256-GCM)
async function encryptFileWithAES(arrayBuffer) {
    const key = await window.crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encryptedBuf = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        key,
        arrayBuffer
    );
    const exportedRaw = await window.crypto.subtle.exportKey("raw", key);
    return {
        ciphertextBlob: new Blob([encryptedBuf], { type: "application/octet-stream" }),
        keyB64: window.TMCrypto.toBase64(new Uint8Array(exportedRaw)),
        ivB64: window.TMCrypto.toBase64(iv),
    };
}

async function decryptFileWithAES(arrayBuffer, keyB64, ivB64) {
    const rawKey = window.TMCrypto.fromBase64(keyB64);
    const iv = window.TMCrypto.fromBase64(ivB64);
    const cryptoKey = await window.crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "AES-GCM" },
        false,
        ["decrypt"]
    );
    const decryptedBuf = await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: iv },
        cryptoKey,
        arrayBuffer
    );
    return decryptedBuf;
}

function sendWebNotification(title, body) {
    if ("Notification" in window && Notification.permission === "granted") {
        try {
            new Notification(title, {
                body,
                icon: "https://polygonal.in/polygonal_favicon.png",
            });
        } catch (e) {}
    }
}

// =========================================================================
// INITIALIZATION
// =========================================================================
window.addEventListener("DOMContentLoaded", async () => {
    try {
        console.log("[TM] Initializing Post-Quantum WASM Cryptographic Core...");
        await window.TMCrypto.init("/static/ternaryshield.wasm");
        checkExistingSession();
    } catch (e) {
        console.error("[TM] Failed to load WASM engine:", e);
        showAuthError("Failed to initialize Post-Quantum WASM engine: " + e.message);
    }
});

function checkExistingSession() {
    const token = localStorage.getItem("tm_token");
    const username = localStorage.getItem("tm_username");
    const displayName = localStorage.getItem("tm_display_name");
    const fingerprint = localStorage.getItem("tm_fingerprint");
    const privateContextB64 = localStorage.getItem("tm_private_context");

    if (token && username && privateContextB64) {
        currentUser = {
            token,
            username,
            displayName: displayName || username,
            fingerprint,
            privateContext: window.TMCrypto.fromBase64(privateContextB64),
        };
        enterApp();
    } else {
        authModal.style.display = "flex";
        appContainer.style.display = "none";
    }
}

// =========================================================================
// AUTH HANDLERS
// =========================================================================
function setAuthMode(registerMode) {
    isRegisterMode = registerMode;
    authError.style.display = "none";
    if (isRegisterMode) {
        if (tabRegister) tabRegister.classList.add("active");
        if (tabLogin) tabLogin.classList.remove("active");
        groupDisplayName.style.display = "block";
        btnAuthSubmit.textContent = "Initialize Post-Quantum Vault";
        authSwitchText.textContent = "Already have a sovereign vault?";
        btnToggleAuth.textContent = "Log In";
    } else {
        if (tabLogin) tabLogin.classList.add("active");
        if (tabRegister) tabRegister.classList.remove("active");
        groupDisplayName.style.display = "none";
        btnAuthSubmit.textContent = "Unlock Sovereign Vault";
        authSwitchText.textContent = "Don't have a vault yet?";
        btnToggleAuth.textContent = "Create Account";
    }
}

if (tabRegister) tabRegister.addEventListener("click", () => setAuthMode(true));
if (tabLogin) tabLogin.addEventListener("click", () => setAuthMode(false));
btnToggleAuth.addEventListener("click", () => setAuthMode(!isRegisterMode));

authForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    authError.style.display = "none";

    const username = document.getElementById("auth-username").value.trim().toLowerCase();
    const password = document.getElementById("auth-password").value;
    const displayName = document.getElementById("auth-display-name").value.trim();

    if (!username) {
        showAuthError("Please enter a username or handle");
        return;
    }

    if (isRegisterMode) {
        btnAuthSubmit.disabled = true;
        btnAuthSubmit.textContent = "Generating 768-bit PQC Keys...";

        try {
            const idKeypair = window.TMCrypto.generateKeyPair();
            const fingerprint = await window.TMCrypto.computeFingerprint(idKeypair.publicKey);

            const oneTimeKeys = [];
            for (let i = 1; i <= 5; i++) {
                const otk = window.TMCrypto.generateKeyPair();
                oneTimeKeys.push({ key_id: i, public_key: otk.publicKeyB64 });
            }

            const resp = await fetch("/api/auth/register", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    username,
                    display_name: displayName || username,
                    password,
                    identity_key: idKeypair.publicKeyB64,
                    fingerprint,
                    one_time_prekeys: oneTimeKeys,
                }),
            });

            const data = await resp.json();
            if (!resp.ok) throw new Error(data.detail || "Registration failed");

            localStorage.setItem("tm_token", data.token);
            localStorage.setItem("tm_username", data.username);
            localStorage.setItem("tm_display_name", data.display_name);
            localStorage.setItem("tm_fingerprint", data.fingerprint);
            localStorage.setItem("tm_private_context", idKeypair.privateContextB64);

            currentUser = {
                token: data.token,
                username: data.username,
                displayName: data.display_name,
                fingerprint: data.fingerprint,
                privateContext: idKeypair.privateContext,
            };

            enterApp();
        } catch (err) {
            showAuthError(err.message);
        } finally {
            btnAuthSubmit.disabled = false;
            btnAuthSubmit.textContent = "Initialize Post-Quantum Vault";
        }
    } else {
        btnAuthSubmit.disabled = true;
        btnAuthSubmit.textContent = "Unlocking Vault...";

        try {
            const resp = await fetch("/api/auth/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username, password }),
            });

            const data = await resp.json();
            if (!resp.ok) {
                if (resp.status === 404) {
                    showAuthError(`Account '@${escapeHtml(username)}' not found. <a id="link-quick-create" style="color:var(--accent-cyan); text-decoration:underline; cursor:pointer; font-weight:600; margin-left:6px;">Create Account now &rarr;</a>`);
                    const quickLink = document.getElementById("link-quick-create");
                    if (quickLink) {
                        quickLink.onclick = () => {
                            setAuthMode(true);
                            document.getElementById("auth-username").value = username;
                            document.getElementById("auth-display-name").focus();
                        };
                    }
                    return;
                }
                throw new Error(data.detail || "Login failed");
            }

            let privContextB64 = localStorage.getItem("tm_private_context");
            if (!privContextB64) {
                const freshKeys = window.TMCrypto.generateKeyPair();
                privContextB64 = freshKeys.privateContextB64;
                localStorage.setItem("tm_private_context", privContextB64);
            }

            localStorage.setItem("tm_token", data.token);
            localStorage.setItem("tm_username", data.username);
            localStorage.setItem("tm_display_name", data.display_name);
            localStorage.setItem("tm_fingerprint", data.fingerprint);

            currentUser = {
                token: data.token,
                username: data.username,
                displayName: data.display_name,
                fingerprint: data.fingerprint,
                privateContext: window.TMCrypto.fromBase64(privContextB64),
            };

            enterApp();
        } catch (err) {
            showAuthError(err.message);
        } finally {
            btnAuthSubmit.disabled = false;
            btnAuthSubmit.textContent = "Unlock Sovereign Vault";
        }
    }
});

function showAuthError(htmlOrText) {
    authError.innerHTML = htmlOrText;
    authError.style.display = "block";
}

btnLogout.addEventListener("click", () => {
    if (userPollInterval) clearInterval(userPollInterval);
    localStorage.clear();
    location.reload();
});

// =========================================================================
// MAIN APP WORKFLOW
// =========================================================================
function enterApp() {
    authModal.style.display = "none";
    appContainer.style.display = "flex";

    myAvatar.textContent = currentUser.displayName.charAt(0).toUpperCase();
    myName.textContent = currentUser.displayName;
    if (myUsername) myUsername.textContent = `@${currentUser.username}`;

    if ("Notification" in window && Notification.permission === "default") {
        Notification.requestPermission();
    }

    connectWebSocket();
    refreshAllData();

    if (!userPollInterval) {
        userPollInterval = setInterval(refreshAllData, 10000);
    }

    // On mobile/tablet screens, slide open the contacts drawer if no conversation is open
    if (window.innerWidth <= 960 && !activeRecipient) {
        openSidebarDrawer();
    }
}

async function refreshAllData() {
    await Promise.all([
        loadContactsList(),
        loadGroupsList(),
        loadPendingRequests()
    ]);
}

// WebSocket Connection
function connectWebSocket() {
    const protocol = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${location.host}/ws?token=${currentUser.token}`;

    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        console.log("[TM-WS] Connected to Netcup RS 2000 Blind Relay.");
    };

    ws.onmessage = async (event) => {
        try {
            const data = JSON.parse(event.data);
            handleIncomingEvent(data);
        } catch (e) {
            console.error("[TM-WS] Packet parsing error:", e);
        }
    };

    ws.onclose = (event) => {
        if (event.code === 4001) {
            console.warn("[TM-WS] Disconnected by server: Single session enforcement.");
            return;
        }
        console.warn("[TM-WS] Disconnected. Reconnecting in 3s...");
        setTimeout(connectWebSocket, 3000);
    };
}

async function handleIncomingEvent(data) {
    if (data.type === "session_terminated") {
        console.warn("[TM] Session terminated: logged in from another device or window.");
        if (ws) {
            try { ws.close(4001); } catch (e) {}
            ws = null;
        }
        localStorage.clear();
        if (sessionTerminatedModal) sessionTerminatedModal.style.display = "flex";
        return;
    } else if (data.type === "call_offer") {
        handleIncomingCall(data);
    } else if (data.type === "call_answer") {
        handleCallAnswer(data);
    } else if (data.type === "ice_candidate") {
        handleIceCandidate(data);
    } else if (data.type === "call_hangup" || data.type === "call_reject") {
        handleCallEnded(data);
    } else if (data.type === "group_call_peers") {
        console.log("[TM-Call] Active peers in room:", data.peers);
    } else if (data.type === "group_call_peer_joined") {
        console.log(`[TM-Call] Peer @${data.peer} joined group call`);
    } else if (data.type === "group_call_peer_left") {
        console.log(`[TM-Call] Peer @${data.peer} left group call`);
    } else if (data.type === "message") {
        try {
            const ctBytes = window.TMCrypto.fromBase64(data.ct_pqc);
            const sharedSecret = window.TMCrypto.decapsulate(ctBytes, currentUser.privateContext);
            const plaintext = await window.TMCrypto.decryptMessage(sharedSecret, data.iv, data.ciphertext);

            const msgObj = {
                msg_id: data.msg_id,
                sender: data.sender,
                text: plaintext,
                time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
                status: "read",
                is_incoming: true,
            };

            saveMessage(data.sender, msgObj);
            playMessageChime();

            if (document.hidden) {
                sendWebNotification(`TernaryMessanger: @${data.sender}`, getPreviewText(msgObj));
            }

            if (activeChatType === "direct" && activeRecipient === data.sender) {
                renderMessageBubble(msgObj);
                scrollToBottom();

                ws.send(JSON.stringify({
                    type: "read_receipt",
                    msg_id: data.msg_id,
                    sender: data.sender,
                }));
            } else {
                updateContactBadge(data.sender, plaintext);
            }
        } catch (e) {
            console.error("[TM] Failed to decrypt incoming PQC message:", e);
            const errObj = {
                msg_id: data.msg_id,
                sender: data.sender,
                text: "⚠️ [Encrypted message could not be decrypted — key mismatch. Refresh contacts or re-login on original device.]",
                time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
                status: "read",
                is_incoming: true,
            };
            saveMessage(data.sender, errObj);
            if (activeChatType === "direct" && activeRecipient === data.sender) {
                renderMessageBubble(errObj);
                scrollToBottom();
            } else {
                updateContactBadge(data.sender, "⚠️ Key mismatch");
            }
        }
    } else if (data.type === "group_message") {
        try {
            const ctBytes = window.TMCrypto.fromBase64(data.ct_pqc);
            const groupSecret = window.TMCrypto.decapsulate(ctBytes, currentUser.privateContext);
            const plaintext = await window.TMCrypto.decryptMessage(groupSecret, data.iv, data.ciphertext);

            const msgObj = {
                msg_id: data.msg_id,
                group_id: data.group_id,
                sender: data.sender,
                text: plaintext,
                time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
                is_incoming: true,
                is_group: true,
            };

            saveGroupMessage(data.group_id, msgObj);
            playMessageChime();

            if (document.hidden) {
                sendWebNotification(`Group [${data.group_id}]: @${data.sender}`, getPreviewText(msgObj));
            }

            if (activeChatType === "group" && activeRecipient === data.group_id) {
                renderMessageBubble(msgObj);
                scrollToBottom();
            } else {
                updateGroupBadge(data.group_id, plaintext);
            }
        } catch (e) {
            console.error("[TM] Group message decryption failed:", e);
        }
    } else if (data.type === "contact_invitation") {
        playInviteChime();
        sendWebNotification("New Chat Invitation", `@${data.from.username} sent you a sovereign chat invitation!`);
        loadPendingRequests();
    } else if (data.type === "contact_accepted") {
        playInviteChime();
        sendWebNotification("Invitation Accepted!", `@${data.user.username} accepted your invitation. You can now chat!`);
        loadContactsList();
    } else if (data.type === "group_invite") {
        playInviteChime();
        sendWebNotification("Added to Group", `You were added to group "${data.group.group_name}"`);
        loadGroupsList();
    } else if (data.type === "ack") {
        updateMessageStatus(data.msg_id, data.status);
    } else if (data.type === "delivery_receipt") {
        updateMessageStatus(data.msg_id, "delivered");
    } else if (data.type === "read_receipt") {
        updateMessageStatus(data.msg_id, "read");
    } else if (data.type === "presence") {
        updateUserPresence(data.username, data.status === "online");
    } else if (data.type === "error") {
        alert(data.detail || data.message || "An error occurred.");
    }
}

// =========================================================================
// CONTACTS & INVITATIONS
// =========================================================================
async function loadContactsList() {
    if (!currentUser || !currentUser.token) return;
    try {
        const resp = await fetch(`/api/contacts?token=${currentUser.token}`);
        if (!resp.ok) return;
        const data = await resp.json();
        cachedContacts = data.contacts || [];
        if (currentSidebarTab === "chats") {
            filterAndRenderSidebar();
        }
    } catch (e) {
        console.error("[TM] Failed to load contacts:", e);
    }
}

async function loadGroupsList() {
    if (!currentUser || !currentUser.token) return;
    try {
        const resp = await fetch(`/api/groups?token=${currentUser.token}`);
        if (!resp.ok) return;
        const data = await resp.json();
        cachedGroups = data.groups || [];
        if (currentSidebarTab === "groups") {
            filterAndRenderSidebar();
        }
    } catch (e) {
        console.error("[TM] Failed to load groups:", e);
    }
}

async function loadPendingRequests() {
    if (!currentUser || !currentUser.token) return;
    try {
        const resp = await fetch(`/api/contacts/requests?token=${currentUser.token}`);
        if (!resp.ok) return;
        const data = await resp.json();
        cachedRequests = data.requests || [];
        
        if (cachedRequests.length > 0) {
            notificationsBadge.style.display = "inline-block";
            notificationsBadge.textContent = cachedRequests.length;
            if (drawerUnreadBadge) {
                drawerUnreadBadge.style.display = "inline-block";
                drawerUnreadBadge.textContent = cachedRequests.length;
            }
        } else {
            notificationsBadge.style.display = "none";
            if (drawerUnreadBadge) {
                drawerUnreadBadge.style.display = "none";
            }
        }
        renderInvitationsModal();
    } catch (e) {
        console.error("[TM] Failed to load requests:", e);
    }
}

function filterAndRenderSidebar() {
    const rawQuery = (userSearchInput?.value || "").trim().toLowerCase();
    const query = rawQuery.startsWith("@") ? rawQuery.slice(1) : rawQuery;

    if (currentSidebarTab === "chats") {
        let filtered = cachedContacts;
        if (query) {
            filtered = cachedContacts.filter(u =>
                (u.username && u.username.toLowerCase().includes(query)) ||
                (u.display_name && u.display_name.toLowerCase().includes(query))
            );
        }
        renderContactsList(filtered);
    } else {
        let filtered = cachedGroups;
        if (query) {
            filtered = cachedGroups.filter(g =>
                (g.group_name && g.group_name.toLowerCase().includes(query))
            );
        }
        renderGroupsList(filtered);
    }
}

function renderContactsList(contacts) {
    const prevScroll = chatList.scrollTop;
    chatList.innerHTML = "";

    if (contacts.length === 0) {
        const isSearching = (userSearchInput?.value || "").trim().length > 0;
        chatList.innerHTML = `
          <div style="padding: 24px; text-align: center; color: var(--text-muted); font-size: 13px;">
            ${isSearching ? 'No contacts match your search.' : 'No contacts yet.<br><br><button onclick="openAddContactModal()" class="btn-primary" style="width:auto; padding:6px 14px; font-size:12px;">+ Add Contact</button>'}
          </div>`;
        return;
    }

    contacts.forEach(u => {
        const item = document.createElement("div");
        item.className = `chat-item ${activeChatType === 'direct' && activeRecipient === u.username ? 'active' : ''}`;
        item.id = `chat-item-${u.username}`;
        item.onclick = () => selectContact(u);

        const lastMsg = getLastMessage(u.username);
        const previewText = lastMsg ? getPreviewText(lastMsg) : "Encrypted Post-Quantum Ready";
        const previewTime = lastMsg ? lastMsg.time : "";

        item.innerHTML = `
          <div class="avatar-wrap">
            <div class="avatar">${escapeHtml(u.display_name.charAt(0).toUpperCase())}</div>
            <span class="status-indicator ${u.is_online ? 'online' : 'offline'}" id="status-dot-${u.username}" title="${u.is_online ? 'Online' : 'Offline'}"></span>
          </div>
          <div class="chat-item-info">
            <div class="chat-item-name">
              <span class="chat-item-display">${escapeHtml(u.display_name)}</span>
              <span class="chat-item-time" style="font-size: 11px; color: var(--text-muted); font-weight: normal;">${escapeHtml(previewTime)}</span>
            </div>
            <div class="chat-item-handle">
              <span>@${escapeHtml(u.username)}</span>
              <span>·</span>
              <span id="status-text-${u.username}" style="color: ${u.is_online ? 'var(--accent-emerald)' : 'var(--text-muted)'}; font-size: 10px;">${u.is_online ? 'online' : 'offline'}</span>
            </div>
            <div class="chat-item-preview" id="preview-${u.username}">${escapeHtml(previewText)}</div>
          </div>
        `;
        chatList.appendChild(item);
    });
    chatList.scrollTop = prevScroll;
}

function renderGroupsList(groups) {
    const prevScroll = chatList.scrollTop;
    chatList.innerHTML = "";

    if (groups.length === 0) {
        chatList.innerHTML = `
          <div style="padding: 24px; text-align: center; color: var(--text-muted); font-size: 13px;">
            No groups created yet.<br><br><button onclick="openCreateGroupModal()" class="btn-primary" style="width:auto; padding:6px 14px; font-size:12px;">+ Create Group</button>
          </div>`;
        return;
    }

    groups.forEach(g => {
        const item = document.createElement("div");
        item.className = `chat-item ${activeChatType === 'group' && activeRecipient === g.group_id ? 'active' : ''}`;
        item.id = `group-item-${g.group_id}`;
        item.onclick = () => selectGroup(g);

        const lastMsg = getLastGroupMessage(g.group_id);
        const previewText = lastMsg ? `${lastMsg.sender}: ${getPreviewText(lastMsg)}` : "Post-Quantum Group Room";
        const previewTime = lastMsg ? lastMsg.time : "";

        item.innerHTML = `
          <div class="avatar-wrap">
            <div class="avatar" style="background: linear-gradient(135deg, #8b5cf6, #3b82f6);">👥</div>
          </div>
          <div class="chat-item-info">
            <div class="chat-item-name">
              <span class="chat-item-display">${escapeHtml(g.group_name)}</span>
              <span class="chat-item-time" style="font-size: 11px; color: var(--text-muted); font-weight: normal;">${escapeHtml(previewTime)}</span>
            </div>
            <div class="chat-item-handle">
              <span>${g.members_count} members</span>
              <span>·</span>
              <span style="color:var(--accent-cyan); font-size:10px;">Multi-PQC</span>
            </div>
            <div class="chat-item-preview" id="preview-grp-${g.group_id}">${escapeHtml(previewText)}</div>
          </div>
        `;
        chatList.appendChild(item);
    });
    chatList.scrollTop = prevScroll;
}

// Sidebar Tab Switching
tabChats.addEventListener("click", () => {
    currentSidebarTab = "chats";
    tabChats.classList.add("active");
    tabGroups.classList.remove("active");
    filterAndRenderSidebar();
});

tabGroups.addEventListener("click", () => {
    currentSidebarTab = "groups";
    tabGroups.classList.add("active");
    tabChats.classList.remove("active");
    filterAndRenderSidebar();
});

userSearchInput.addEventListener("input", filterAndRenderSidebar);

btnRefreshUsers.addEventListener("click", async () => {
    btnRefreshUsers.classList.add("spinning");
    await refreshAllData();
    setTimeout(() => btnRefreshUsers.classList.remove("spinning"), 600);
});

// =========================================================================
// CHAT INTERACTIONS, SLIDER DRAWER & MOBILE NAVIGATION
// =========================================================================
function openSidebarDrawer() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (sidebar) sidebar.classList.add("drawer-open");
    if (backdrop) backdrop.classList.add("active");
}

function closeSidebarDrawer() {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (sidebar) sidebar.classList.remove("drawer-open");
    if (backdrop) backdrop.classList.remove("active");
}

function toggleSidebarDrawer() {
    const sidebar = document.getElementById("sidebar");
    if (sidebar && sidebar.classList.contains("drawer-open")) {
        closeSidebarDrawer();
    } else {
        openSidebarDrawer();
    }
}

if (btnToggleDrawer) {
    btnToggleDrawer.addEventListener("click", toggleSidebarDrawer);
}
if (btnCloseDrawer) {
    btnCloseDrawer.addEventListener("click", closeSidebarDrawer);
}
if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener("click", closeSidebarDrawer);
}

document.addEventListener("click", (e) => {
    if (e.target && (e.target.id === "btn-empty-open-contacts" || e.target.closest("#btn-empty-open-contacts"))) {
        openSidebarDrawer();
    }
});

// Touch Swipe Gestures for Drawer
let touchStartX = 0;
let touchStartY = 0;

window.addEventListener("touchstart", (e) => {
    if (e.touches && e.touches.length > 0) {
        touchStartX = e.touches[0].clientX;
        touchStartY = e.touches[0].clientY;
    }
}, { passive: true });

window.addEventListener("touchend", (e) => {
    if (window.innerWidth > 960) return;
    if (!e.changedTouches || e.changedTouches.length === 0) return;
    const diffX = e.changedTouches[0].clientX - touchStartX;
    const diffY = e.changedTouches[0].clientY - touchStartY;

    // Ignore mostly vertical gestures
    if (Math.abs(diffY) > Math.abs(diffX) * 0.8) return;

    // Swipe right from left edge opens drawer
    if (diffX > 60 && touchStartX < 50) {
        openSidebarDrawer();
    }
    // Swipe left when drawer is open closes drawer
    else if (diffX < -60) {
        const sidebar = document.getElementById("sidebar");
        if (sidebar && sidebar.classList.contains("drawer-open")) {
            closeSidebarDrawer();
        }
    }
}, { passive: true });

window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
        closeSidebarDrawer();
    }
});

function closeActiveChat(skipHistory = false) {
    activeChatType = null;
    activeRecipient = null;
    activeRecipientInfo = null;

    document.querySelectorAll(".chat-item").forEach(el => el.classList.remove("active"));
    if (appContainer) appContainer.classList.remove("chat-open");

    if (chatHeader) chatHeader.style.display = "none";
    if (chatInputBar) chatInputBar.style.display = "none";

    if (chatMessages) {
        chatMessages.innerHTML = `
          <div class="empty-chat">
            <div style="font-size: 48px;">⚛</div>
            <div style="font-weight: 600; font-size: 16px;">TernaryMessanger Sovereign Vault</div>
            <p style="font-size: 13px; max-width: 360px; text-align: center; line-height: 1.5;">
              Select a verified contact on the left to initiate an end-to-end encrypted Post-Quantum session. Zero plaintexts are ever transmitted or stored on the Netcup server.
            </p>
            <button id="btn-empty-open-contacts" class="btn-primary btn-empty-open" style="margin-top: 14px; width: auto; padding: 12px 24px; display: inline-flex; align-items: center; gap: 8px; border-radius: 20px;">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <line x1="3" y1="12" x2="21" y2="12"></line>
                <line x1="3" y1="6" x2="21" y2="6"></line>
                <line x1="3" y1="18" x2="21" y2="18"></line>
              </svg>
              <span>Open Contacts & Groups</span>
            </button>
          </div>
        `;
    }

    if (!skipHistory && window.history && window.history.state && window.history.state.chatOpen) {
        try {
            window.history.back();
        } catch (e) {}
    }
}

window.addEventListener("popstate", (e) => {
    const sidebar = document.getElementById("sidebar");
    if (sidebar && sidebar.classList.contains("drawer-open")) {
        closeSidebarDrawer();
        return;
    }
    if (appContainer && appContainer.classList.contains("chat-open")) {
        closeActiveChat(true);
    }
});

async function selectContact(user) {
    activeChatType = "direct";
    activeRecipient = user.username;
    activeRecipientInfo = user;

    document.querySelectorAll(".chat-item").forEach(el => el.classList.remove("active"));
    const activeEl = document.getElementById(`chat-item-${user.username}`);
    if (activeEl) activeEl.classList.add("active");

    if (appContainer) appContainer.classList.add("chat-open");

    // Close mobile drawer when contact is selected
    closeSidebarDrawer();

    try {
        if (window.history && window.history.pushState) {
            window.history.pushState({ chatOpen: true, type: "direct", id: user.username }, "");
        }
    } catch (e) {}

    chatHeader.style.display = "flex";
    chatInputBar.style.display = "flex";
    activeChatAvatar.textContent = user.display_name.charAt(0).toUpperCase();
    activeChatName.textContent = user.display_name;
    activeChatStatus.textContent = user.is_online ? "● Online | PQC Verified" : "Offline";

    try {
        const resp = await fetch(`/api/keys/${user.username}/prekey?token=${currentUser.token}`);
        const bundle = await resp.json();
        activeRecipientInfo.identity_key = bundle.identity_key;
        activeRecipientInfo.fingerprint = bundle.fingerprint;
    } catch (e) {
        console.error("[TM] Failed to fetch prekey:", e);
    }

    loadChatHistory(user.username);
    if (window.innerWidth > 960) {
        messageInput.focus();
    }
}

async function selectGroup(group) {
    activeChatType = "group";
    activeRecipient = group.group_id;
    activeRecipientInfo = group;

    document.querySelectorAll(".chat-item").forEach(el => el.classList.remove("active"));
    const activeEl = document.getElementById(`group-item-${group.group_id}`);
    if (activeEl) activeEl.classList.add("active");

    if (appContainer) appContainer.classList.add("chat-open");

    // Close mobile drawer when group is selected
    closeSidebarDrawer();

    try {
        if (window.history && window.history.pushState) {
            window.history.pushState({ chatOpen: true, type: "group", id: group.group_id }, "");
        }
    } catch (e) {}

    chatHeader.style.display = "flex";
    chatInputBar.style.display = "flex";
    activeChatAvatar.textContent = "👥";
    activeChatName.textContent = group.group_name;
    activeChatStatus.textContent = `${group.members_count} participants | Post-Quantum Group Room`;

    loadGroupChatHistory(group.group_id);
    if (window.innerWidth > 960) {
        messageInput.focus();
    }
}

function loadChatHistory(username) {
    chatMessages.innerHTML = "";
    const messages = getSavedMessages(username);
    if (messages.length === 0) {
        chatMessages.innerHTML = `
          <div class="empty-chat">
            <div class="pqc-pill" style="font-size: 12px; padding: 6px 14px;">
              🛡️ End-to-End Post-Quantum Encrypted
            </div>
            <p style="font-size: 12px; color: var(--text-muted); margin-top: 6px;">
              Messages to ${escapeHtml(activeRecipientInfo.display_name)} are secured by TernaryShield-V2.
            </p>
          </div>
        `;
    } else {
        messages.forEach(m => renderMessageBubble(m));
        scrollToBottom();
    }
}

function loadGroupChatHistory(groupId) {
    chatMessages.innerHTML = "";
    const messages = getSavedGroupMessages(groupId);
    if (messages.length === 0) {
        chatMessages.innerHTML = `
          <div class="empty-chat">
            <div class="pqc-pill" style="font-size: 12px; padding: 6px 14px;">
              🛡️ Multi-Party Post-Quantum Group
            </div>
            <p style="font-size: 12px; color: var(--text-muted); margin-top: 6px;">
              Every message is pairwise post-quantum encapsulated to all room members.
            </p>
          </div>
        `;
    } else {
        messages.forEach(m => renderMessageBubble(m));
        scrollToBottom();
    }
}

function parseMessagePayload(text) {
    if (typeof text !== "string") return { type: "text", text: String(text || "") };
    if (text.startsWith("{") && text.endsWith("}")) {
        try {
            const parsed = JSON.parse(text);
            if (parsed && (parsed._tm || parsed.type === "file" || parsed.type === "voice")) {
                return parsed;
            }
        } catch (e) {}
    }
    return { type: "text", text };
}

function getPreviewText(lastMsg) {
    if (!lastMsg) return "Encrypted Post-Quantum Ready";
    const payload = parseMessagePayload(lastMsg.text);
    if (payload.type === "file") {
        return (payload.mime_type && payload.mime_type.startsWith("image/")) ? "📷 Photo" : `📎 ${payload.file_name}`;
    } else if (payload.type === "voice") {
        return `🎙️ Voice note (${formatDuration(payload.duration || 0)})`;
    }
    return payload.text || "";
}

function formatDuration(sec) {
    if (!sec || isNaN(sec)) return "00:00";
    const m = String(Math.floor(sec / 60)).padStart(2, "0");
    const s = String(Math.floor(sec % 60)).padStart(2, "0");
    return `${m}:${s}`;
}

function getFileIcon(mime, name) {
    if (!mime) mime = "";
    if (!name) name = "";
    if (mime.startsWith("image/")) return "🖼️";
    if (mime.startsWith("video/")) return "🎥";
    if (mime.startsWith("audio/")) return "🎵";
    if (mime.includes("pdf")) return "📄";
    if (mime.includes("zip") || mime.includes("tar") || mime.includes("rar") || mime.includes("7z")) return "📦";
    if (mime.includes("word") || mime.includes("text") || name.endsWith(".txt") || name.endsWith(".md")) return "📝";
    return "📁";
}

function buildFileBubbleHtml(msgId, payload) {
    const isImg = payload.mime_type && payload.mime_type.startsWith("image/");
    if (isImg) {
        return `
          <div class="msg-media-wrap" id="media-wrap-${msgId}">
            <div style="font-size:12px; color:var(--text-muted); padding:10px 0; display:flex; align-items:center; gap:8px;">
              <span class="spinner" style="display:inline-block; width:12px; height:12px; border:2px solid var(--accent-cyan); border-top-color:transparent; border-radius:50%; animation:spin 1s linear infinite;"></span>
              Decrypting sovereign photo...
            </div>
          </div>
        `;
    }

    return `
      <div class="file-card" id="file-card-${msgId}">
        <div class="file-icon">${getFileIcon(payload.mime_type, payload.file_name)}</div>
        <div class="file-info">
          <div class="file-name" title="${escapeHtml(payload.file_name)}">${escapeHtml(payload.file_name)}</div>
          <div class="file-meta">
            <span>${formatBytes(payload.file_size)}</span>
            <span>•</span>
            <span style="color:var(--accent-cyan);">PQC AES-256</span>
          </div>
        </div>
        <button type="button" class="btn-download-file" id="btn-dl-${msgId}">
          <span>⬇</span> Download
        </button>
      </div>
    `;
}

function wireFileBubbleEvents(msgId, payload) {
    const isImg = payload.mime_type && payload.mime_type.startsWith("image/");
    if (isImg) {
        const wrap = document.getElementById(`media-wrap-${msgId}`);
        if (!wrap) return;

        fetch(`/api/files/${payload.file_id}?token=${currentUser.token}`)
            .then(async resp => {
                if (resp.status === 410) {
                    wrap.innerHTML = `<div class="file-expired-card">⚠️ Photo expired (removed from server after 7 days)</div>`;
                    return;
                }
                if (!resp.ok) throw new Error("Failed to download image ciphertext");
                const cipherBuf = await resp.arrayBuffer();
                const plainBuf = await decryptFileWithAES(cipherBuf, payload.key, payload.iv);
                const blob = new Blob([plainBuf], { type: payload.mime_type });
                const blobUrl = URL.createObjectURL(blob);
                wrap.innerHTML = `
                  <img src="${blobUrl}" class="msg-img-preview" alt="${escapeHtml(payload.file_name)}" onclick="window.open('${blobUrl}', '_blank')">
                  <div style="font-size:11px; color:var(--text-muted); display:flex; justify-content:space-between; margin-top:2px;">
                    <span>${escapeHtml(payload.file_name)}</span>
                    <span>${formatBytes(payload.file_size)}</span>
                  </div>
                `;
                scrollToBottom();
            })
            .catch(err => {
                wrap.innerHTML = `<div style="font-size:11px; color:#ef4444;">Failed to decrypt image: ${escapeHtml(err.message)}</div>`;
            });
        return;
    }

    const btnDl = document.getElementById(`btn-dl-${msgId}`);
    if (!btnDl) return;

    btnDl.addEventListener("click", async () => {
        const origText = btnDl.innerHTML;
        btnDl.innerHTML = `<span>⏳</span> Decrypting...`;
        btnDl.disabled = true;

        try {
            const resp = await fetch(`/api/files/${payload.file_id}?token=${currentUser.token}`);
            if (resp.status === 410) {
                const card = document.getElementById(`file-card-${msgId}`);
                if (card) card.outerHTML = `<div class="file-expired-card">⚠️ File expired (removed from server after 7 days)</div>`;
                return;
            }
            if (!resp.ok) throw new Error("Download failed: " + resp.statusText);

            const cipherBuf = await resp.arrayBuffer();
            const plainBuf = await decryptFileWithAES(cipherBuf, payload.key, payload.iv);
            const blob = new Blob([plainBuf], { type: payload.mime_type || "application/octet-stream" });
            const blobUrl = URL.createObjectURL(blob);

            const a = document.createElement("a");
            a.href = blobUrl;
            a.download = payload.file_name;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);

            btnDl.innerHTML = origText;
            btnDl.disabled = false;
        } catch (e) {
            console.error("[TM-File] Download failed:", e);
            alert("File download failed: " + e.message);
            btnDl.innerHTML = origText;
            btnDl.disabled = false;
        }
    });
}

function buildVoiceBubbleHtml(msgId, payload) {
    return `
      <div class="audio-player-bubble" id="audio-bubble-${msgId}">
        <button class="btn-play-audio" id="btn-play-${msgId}" type="button">▶</button>
        <div class="audio-progress" id="audio-prog-wrap-${msgId}">
          <div class="audio-progress-bar" id="audio-prog-${msgId}"></div>
        </div>
        <div class="audio-duration" id="audio-dur-${msgId}">${formatDuration(payload.duration || 0)}</div>
      </div>
    `;
}

function wireVoiceBubbleEvents(msgId, payload) {
    const btnPlay = document.getElementById(`btn-play-${msgId}`);
    const progBar = document.getElementById(`audio-prog-${msgId}`);
    const progWrap = document.getElementById(`audio-prog-wrap-${msgId}`);
    const durEl = document.getElementById(`audio-dur-${msgId}`);
    if (!btnPlay) return;

    let audio = null;
    let isPlaying = false;

    btnPlay.addEventListener("click", async () => {
        if (audio) {
            if (isPlaying) {
                audio.pause();
                isPlaying = false;
                btnPlay.textContent = "▶";
            } else {
                audio.play();
                isPlaying = true;
                btnPlay.textContent = "❚❚";
            }
            return;
        }

        btnPlay.textContent = "...";
        btnPlay.disabled = true;

        try {
            const resp = await fetch(`/api/files/${payload.file_id}?token=${currentUser.token}`);
            if (resp.status === 410) {
                const bubble = document.getElementById(`audio-bubble-${msgId}`);
                if (bubble) bubble.outerHTML = `<div class="file-expired-card">⚠️ Voice note expired (removed after 7 days)</div>`;
                return;
            }
            if (!resp.ok) throw new Error("Failed to load audio");

            const cipherBuf = await resp.arrayBuffer();
            const plainBuf = await decryptFileWithAES(cipherBuf, payload.key, payload.iv);
            const blob = new Blob([plainBuf], { type: payload.mime_type || "audio/webm" });
            const url = URL.createObjectURL(blob);

            audio = new Audio(url);
            btnPlay.disabled = false;
            audio.play();
            isPlaying = true;
            btnPlay.textContent = "❚❚";

            audio.ontimeupdate = () => {
                if (audio.duration) {
                    const pct = (audio.currentTime / audio.duration) * 100;
                    progBar.style.width = `${pct}%`;
                    durEl.textContent = formatDuration(audio.currentTime);
                }
            };

            audio.onended = () => {
                isPlaying = false;
                btnPlay.textContent = "▶";
                progBar.style.width = "0%";
                durEl.textContent = formatDuration(payload.duration || 0);
            };

            progWrap.addEventListener("click", (e) => {
                if (!audio || !audio.duration) return;
                const rect = progWrap.getBoundingClientRect();
                const pos = (e.clientX - rect.left) / rect.width;
                audio.currentTime = pos * audio.duration;
            });
        } catch (e) {
            console.error("[TM-Voice] Voice note play error:", e);
            btnPlay.textContent = "▶";
            btnPlay.disabled = false;
            alert("Could not play voice note: " + e.message);
        }
    });
}

function renderMessageBubble(msg) {
    const bubble = document.createElement("div");
    bubble.className = `message-bubble ${msg.is_incoming ? 'incoming' : 'outgoing'}`;
    bubble.id = `msg-bubble-${msg.msg_id}`;

    let senderTagHtml = "";
    if (msg.is_group && msg.is_incoming) {
        senderTagHtml = `<div class="msg-sender-tag">@${escapeHtml(msg.sender)}</div>`;
    }

    let statusHtml = "";
    if (!msg.is_incoming && !msg.is_group) {
        const statusClass = msg.status === "read" ? "status-check read" : "status-check";
        const symbol = msg.status === "read" ? "✓✓" : (msg.status === "delivered" ? "✓✓" : "✓");
        statusHtml = `<span class="${statusClass}" id="status-${msg.msg_id}">${symbol}</span>`;
    }

    const payload = parseMessagePayload(msg.text);
    let contentHtml = "";
    if (payload.type === "file") {
        contentHtml = buildFileBubbleHtml(msg.msg_id, payload);
    } else if (payload.type === "voice") {
        contentHtml = buildVoiceBubbleHtml(msg.msg_id, payload);
    } else {
        contentHtml = `<div>${escapeHtml(payload.text)}</div>`;
    }

    bubble.innerHTML = `
      ${senderTagHtml}
      ${contentHtml}
      <div class="message-meta">
        <span>🔒</span>
        <span>${msg.time}</span>
        ${statusHtml}
      </div>
    `;
    chatMessages.appendChild(bubble);

    if (payload.type === "file") {
        wireFileBubbleEvents(msg.msg_id, payload);
    } else if (payload.type === "voice") {
        wireVoiceBubbleEvents(msg.msg_id, payload);
    }
}

// Unified Send Encrypted Payload (Direct & Group)
async function sendEncryptedPayload(text) {
    if (!text || !activeRecipient) return;

    const msgId = "urn:uuid:" + crypto.randomUUID();
    const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    if (activeChatType === "direct") {
        try {
            if (!activeRecipientInfo.identity_key) {
                const resp = await fetch(`/api/keys/${activeRecipient}/prekey?token=${currentUser.token}`);
                const bundle = await resp.json();
                activeRecipientInfo.identity_key = bundle.identity_key;
            }

            const targetPkBytes = window.TMCrypto.fromBase64(activeRecipientInfo.identity_key);
            const kemResult = window.TMCrypto.encapsulate(targetPkBytes);
            const encPayload = await window.TMCrypto.encryptMessage(kemResult.sharedSecret, text);

            const packet = {
                type: "message",
                msg_id: msgId,
                recipient: activeRecipient,
                key_id: 0,
                ct_pqc: kemResult.ciphertextB64,
                iv: encPayload.iv,
                ciphertext: encPayload.ciphertext,
            };

            if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify(packet));
            }

            const msgObj = {
                msg_id: msgId,
                sender: currentUser.username,
                text: text,
                time: timeStr,
                status: "sent",
                is_incoming: false,
            };

            saveMessage(activeRecipient, msgObj);
            renderMessageBubble(msgObj);
            scrollToBottom();

            const prevEl = document.getElementById(`preview-${activeRecipient}`);
            if (prevEl) prevEl.textContent = getPreviewText(msgObj);
        } catch (e) {
            console.error("[TM] Direct encryption error:", e);
            alert("Encryption error: " + e.message);
        }
    } else {
        // Multi-Party PQC Group Message
        try {
            const mResp = await fetch(`/api/groups/${activeRecipient}/members?token=${currentUser.token}`);
            const mData = await mResp.json();
            const members = mData.members || [];

            // 1. Generate Ephemeral Group Session Key (32 bytes)
            const sessionKey = crypto.getRandomValues(new Uint8Array(32));
            const encPayload = await window.TMCrypto.encryptMessage(sessionKey, text);

            // 2. Encapsulate Pairwise to each member using TernaryShield-V2
            const recipientsBundles = [];
            for (const m of members) {
                if (m.username === currentUser.username) continue;
                const mPkBytes = window.TMCrypto.fromBase64(m.identity_key);
                const kem = window.TMCrypto.encapsulate(mPkBytes);
                const keyWrap = await window.TMCrypto.encryptMessage(kem.sharedSecret, window.TMCrypto.toBase64(sessionKey));
                recipientsBundles.push({
                    username: m.username,
                    ct_pqc: kem.ciphertextB64,
                    wrap_iv: keyWrap.iv,
                    wrap_ct: keyWrap.ciphertext,
                });
            }

            const packet = {
                type: "group_message",
                msg_id: msgId,
                group_id: activeRecipient,
                iv: encPayload.iv,
                ciphertext: encPayload.ciphertext,
                recipients: recipientsBundles,
            };

            if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify(packet));
            }

            const msgObj = {
                msg_id: msgId,
                group_id: activeRecipient,
                sender: currentUser.username,
                text: text,
                time: timeStr,
                is_incoming: false,
                is_group: true,
            };

            saveGroupMessage(activeRecipient, msgObj);
            renderMessageBubble(msgObj);
            scrollToBottom();

            const prevEl = document.getElementById(`preview-grp-${activeRecipient}`);
            if (prevEl) prevEl.textContent = `${currentUser.username}: ${getPreviewText(msgObj)}`;
        } catch (e) {
            console.error("[TM] Group encryption error:", e);
            alert("Group encryption error: " + e.message);
        }
    }
}

// Send Text Message
btnSendMessage.addEventListener("click", sendMessage);
messageInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") sendMessage();
});

async function sendMessage() {
    const text = messageInput.value.trim();
    if (!text || !activeRecipient) return;
    messageInput.value = "";
    await sendEncryptedPayload(text);
}

// =========================================================================
// FILE ATTACHMENTS (Zero-Knowledge AES-256-GCM + PQC KEM)
// =========================================================================
btnAttachFile.addEventListener("click", () => {
    if (!activeRecipient) {
        alert("Please select a contact or group first.");
        return;
    }
    fileInput.click();
});

fileInput.addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;

    const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10 MB
    if (file.size > MAX_FILE_SIZE) {
        alert(`File size exceeds 10 MB limit (${formatBytes(file.size)}). Please select a file up to 10 MB.`);
        fileInput.value = "";
        return;
    }

    const originalName = file.name;
    const mimeType = file.type || "application/octet-stream";
    const fileSize = file.size;

    try {
        messageInput.placeholder = `Encrypting & uploading ${originalName}...`;
        const arrayBuf = await file.arrayBuffer();
        const encrypted = await encryptFileWithAES(arrayBuf);

        const formData = new FormData();
        formData.append("file", encrypted.ciphertextBlob, `${file.name}.enc`);
        formData.append("token", currentUser.token);

        const resp = await fetch("/api/files/upload", {
            method: "POST",
            body: formData,
        });
        const textResp = await resp.text();
        let data = null;
        try {
            data = JSON.parse(textResp);
        } catch (e) {
            if (resp.status === 413) {
                throw new Error("File exceeds maximum allowed upload size (10 MB limit).");
            }
            throw new Error(`Upload server error (HTTP ${resp.status}): ${textResp.slice(0, 100)}`);
        }
        if (!resp.ok) throw new Error(data?.detail || data?.message || "File upload failed");

        const filePayload = {
            _tm: 1,
            type: "file",
            file_id: data.file_id,
            file_name: originalName,
            file_size: fileSize,
            mime_type: mimeType,
            key: encrypted.keyB64,
            iv: encrypted.ivB64,
        };

        await sendEncryptedPayload(JSON.stringify(filePayload));
    } catch (err) {
        console.error("[TM-File] File attachment error:", err);
        alert("File attachment error: " + err.message);
    } finally {
        fileInput.value = "";
        messageInput.placeholder = "Type a post-quantum encrypted message...";
    }
});

// =========================================================================
// VOICE NOTE RECORDER (MediaRecorder + PQC AES-256-GCM)
// =========================================================================
let mediaRecorder = null;
let audioChunks = [];
let voiceRecordTimer = null;
let voiceRecordSeconds = 0;
let voiceStream = null;

btnRecordVoice.addEventListener("click", async () => {
    if (!activeRecipient) {
        alert("Please select a chat or group first.");
        return;
    }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        alert("Voice recording is not supported on this browser.");
        return;
    }

    try {
        voiceStream = await navigator.mediaDevices.getUserMedia({ audio: true });
        audioChunks = [];
        mediaRecorder = new MediaRecorder(voiceStream);

        mediaRecorder.ondataavailable = (e) => {
            if (e.data && e.data.size > 0) {
                audioChunks.push(e.data);
            }
        };

        voiceRecordSeconds = 0;
        recordingTimer.textContent = "00:00";
        voiceRecordingBar.style.display = "flex";

        voiceRecordTimer = setInterval(() => {
            voiceRecordSeconds++;
            const mins = String(Math.floor(voiceRecordSeconds / 60)).padStart(2, "0");
            const secs = String(voiceRecordSeconds % 60).padStart(2, "0");
            recordingTimer.textContent = `${mins}:${secs}`;
        }, 1000);

        mediaRecorder.start();
    } catch (e) {
        console.error("[TM-Voice] Mic access error:", e);
        alert("Microphone access error: " + e.message);
    }
});

btnCancelVoice.addEventListener("click", () => {
    stopVoiceRecording(false);
});

btnSendVoice.addEventListener("click", () => {
    stopVoiceRecording(true);
});

function stopVoiceRecording(shouldSend) {
    if (voiceRecordTimer) {
        clearInterval(voiceRecordTimer);
        voiceRecordTimer = null;
    }
    voiceRecordingBar.style.display = "none";

    if (!mediaRecorder) return;

    const seconds = voiceRecordSeconds;

    if (!shouldSend) {
        try { mediaRecorder.stop(); } catch (e) {}
        if (voiceStream) {
            voiceStream.getTracks().forEach(t => t.stop());
            voiceStream = null;
        }
        audioChunks = [];
        return;
    }

    mediaRecorder.onstop = async () => {
        if (voiceStream) {
            voiceStream.getTracks().forEach(t => t.stop());
            voiceStream = null;
        }

        if (audioChunks.length === 0) return;
        const blob = new Blob(audioChunks, { type: "audio/webm" });
        audioChunks = [];

        try {
            const arrayBuf = await blob.arrayBuffer();
            const encrypted = await encryptFileWithAES(arrayBuf);

            const formData = new FormData();
            formData.append("file", encrypted.ciphertextBlob, "voicenote.webm.enc");
            formData.append("token", currentUser.token);

            const resp = await fetch("/api/files/upload", {
                method: "POST",
                body: formData,
            });
            const textResp = await resp.text();
            let data = null;
            try {
                data = JSON.parse(textResp);
            } catch (e) {
                if (resp.status === 413) {
                    throw new Error("Voice note exceeds upload size limit.");
                }
                throw new Error(`Upload server error (HTTP ${resp.status}): ${textResp.slice(0, 100)}`);
            }
            if (!resp.ok) throw new Error(data?.detail || data?.message || "Failed to upload encrypted voice note");

            const voicePayload = {
                _tm: 1,
                type: "voice",
                file_id: data.file_id,
                duration: seconds,
                mime_type: "audio/webm",
                key: encrypted.keyB64,
                iv: encrypted.ivB64,
            };

            await sendEncryptedPayload(JSON.stringify(voicePayload));
        } catch (e) {
            console.error("[TM-Voice] Failed to process voice note:", e);
            alert("Voice note failed: " + e.message);
        }
    };

    try { mediaRecorder.stop(); } catch (e) {}
}

function updateMessageStatus(msgId, status) {
    const el = document.getElementById(`status-${msgId}`);
    if (el) {
        if (status === "read") {
            el.className = "status-check read";
            el.textContent = "✓✓";
        } else if (status === "delivered") {
            el.className = "status-check";
            el.textContent = "✓✓";
        } else {
            el.className = "status-check";
            el.textContent = "✓";
        }
    }
}

// Storage helpers
function getSavedMessages(username) {
    const data = localStorage.getItem(`tm_msgs_${username}`);
    return data ? JSON.parse(data) : [];
}

function saveMessage(username, msgObj) {
    const msgs = getSavedMessages(username);
    msgs.push(msgObj);
    localStorage.setItem(`tm_msgs_${username}`, JSON.stringify(msgs));
}

function getLastMessage(username) {
    const msgs = getSavedMessages(username);
    return msgs.length > 0 ? msgs[msgs.length - 1] : null;
}

function getSavedGroupMessages(groupId) {
    const data = localStorage.getItem(`tm_grp_msgs_${groupId}`);
    return data ? JSON.parse(data) : [];
}

function saveGroupMessage(groupId, msgObj) {
    const msgs = getSavedGroupMessages(groupId);
    msgs.push(msgObj);
    localStorage.setItem(`tm_grp_msgs_${groupId}`, JSON.stringify(msgs));
}

function getLastGroupMessage(groupId) {
    const msgs = getSavedGroupMessages(groupId);
    return msgs.length > 0 ? msgs[msgs.length - 1] : null;
}

function updateContactBadge(username, text) {
    const el = document.getElementById(`preview-${username}`);
    const preview = getPreviewText({ text });
    if (el) el.innerHTML = `<strong>${escapeHtml(preview)}</strong>`;
}

function updateGroupBadge(groupId, text) {
    const el = document.getElementById(`preview-grp-${groupId}`);
    const preview = getPreviewText({ text });
    if (el) el.innerHTML = `<strong>${escapeHtml(preview)}</strong>`;
}

function updateUserPresence(username, isOnline) {
    const contact = cachedContacts.find(u => u.username === username);
    if (contact) {
        contact.is_online = isOnline;
    }

    const dot = document.getElementById(`status-dot-${username}`);
    if (dot) {
        dot.className = `status-indicator ${isOnline ? 'online' : 'offline'}`;
        dot.title = isOnline ? 'Online' : 'Offline';
    }

    const statusTxt = document.getElementById(`status-text-${username}`);
    if (statusTxt) {
        statusTxt.textContent = isOnline ? 'online' : 'offline';
        statusTxt.style.color = isOnline ? 'var(--accent-emerald)' : 'var(--text-muted)';
    }

    if (activeChatType === "direct" && activeRecipient === username) {
        activeChatStatus.textContent = isOnline ? "● Online | PQC Verified" : "Offline";
    }
}

function scrollToBottom() {
    chatMessages.scrollTop = chatMessages.scrollHeight;
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

// =========================================================================
// MODALS MANAGEMENT
// =========================================================================
// 1. Invitations Modal
btnOpenNotifications.addEventListener("click", () => {
    invitationsModal.style.display = "flex";
    loadPendingRequests();
});

btnCloseInvitations.addEventListener("click", () => {
    invitationsModal.style.display = "none";
});

function renderInvitationsModal() {
    invitationsList.innerHTML = "";
    if (cachedRequests.length === 0) {
        invitationsList.innerHTML = `<div style="text-align:center; padding: 20px; color: var(--text-muted);">No pending invitations.</div>`;
        return;
    }

    cachedRequests.forEach(req => {
        const item = document.createElement("div");
        item.className = "search-result-item";
        item.innerHTML = `
          <div style="display:flex; align-items:center; gap:10px;">
            <div class="avatar" style="width:34px; height:34px; font-size:13px;">${escapeHtml(req.display_name.charAt(0).toUpperCase())}</div>
            <div>
              <div style="font-weight:600; font-size:13px;">${escapeHtml(req.display_name)}</div>
              <div style="font-size:11px; color:var(--text-muted);">@${escapeHtml(req.username)} · ${req.created_at}</div>
            </div>
          </div>
          <div style="display:flex; gap:6px;">
            <button class="btn-small-action success" onclick="respondInvitation('${req.username}', 'accept')">Accept</button>
            <button class="btn-small-action danger" onclick="respondInvitation('${req.username}', 'decline')">Decline</button>
          </div>
        `;
        invitationsList.appendChild(item);
    });
}

window.respondInvitation = async function(username, action) {
    try {
        const resp = await fetch(`/api/contacts/respond?token=${currentUser.token}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_username: username, action }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || "Action failed");
        await refreshAllData();
    } catch (e) {
        alert("Error: " + e.message);
    }
};

// 2. Add Contact Modal
window.openAddContactModal = () => {
    addContactModal.style.display = "flex";
    contactSearchInput.value = "";
    searchResultsList.innerHTML = "";
    contactSearchInput.focus();
};

btnOpenAddContact.addEventListener("click", window.openAddContactModal);
btnCloseAddContact.addEventListener("click", () => {
    addContactModal.style.display = "none";
});

btnSearchContact.addEventListener("click", searchUsers);
contactSearchInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") searchUsers();
});

async function searchUsers() {
    const q = contactSearchInput.value.trim();
    if (!q) return;

    searchResultsList.innerHTML = `<div style="text-align:center; padding:12px; color:var(--text-muted);">Searching...</div>`;

    try {
        const resp = await fetch(`/api/users/search?q=${encodeURIComponent(q)}&token=${currentUser.token}`);
        const data = await resp.json();
        const results = data.results || [];

        searchResultsList.innerHTML = "";
        if (results.length === 0) {
            searchResultsList.innerHTML = `<div style="text-align:center; padding:12px; color:var(--text-muted);">No users found matching "${escapeHtml(q)}".</div>`;
            return;
        }

        results.forEach(u => {
            const item = document.createElement("div");
            item.className = "search-result-item";

            let actionBtn = "";
            if (u.contact_status === "self") {
                actionBtn = `<span class="btn-small-action disabled">You</span>`;
            } else if (u.contact_status === "accepted") {
                actionBtn = `<span class="btn-small-action disabled">Connected</span>`;
            } else if (u.contact_status === "pending_sent") {
                actionBtn = `<span class="btn-small-action disabled">Invite Sent</span>`;
            } else if (u.contact_status === "pending_received") {
                actionBtn = `<button class="btn-small-action success" onclick="respondInvitation('${u.username}', 'accept')">Accept</button>`;
            } else {
                actionBtn = `<button class="btn-small-action primary" onclick="sendContactInvite('${u.username}')">+ Invite</button>`;
            }

            item.innerHTML = `
              <div style="display:flex; align-items:center; gap:10px;">
                <div class="avatar" style="width:34px; height:34px; font-size:13px;">${escapeHtml(u.display_name.charAt(0).toUpperCase())}</div>
                <div>
                  <div style="font-weight:600; font-size:13px;">${escapeHtml(u.display_name)}</div>
                  <div style="font-size:11px; color:var(--text-muted); font-family:monospace;">@${escapeHtml(u.username)}</div>
                </div>
              </div>
              <div>${actionBtn}</div>
            `;
            searchResultsList.appendChild(item);
        });
    } catch (e) {
        searchResultsList.innerHTML = `<div style="color:#ef4444; font-size:12px;">Search failed: ${e.message}</div>`;
    }
}

window.sendContactInvite = async function(username) {
    try {
        const resp = await fetch(`/api/contacts/request?token=${currentUser.token}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_username: username }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || "Failed to send invitation");
        alert(data.message || "Invitation sent successfully!");
        searchUsers();
        await refreshAllData();
    } catch (e) {
        alert("Error: " + e.message);
    }
};

// 3. Create Group Modal
window.openCreateGroupModal = () => {
    createGroupModal.style.display = "flex";
    groupNameInput.value = "";
    groupContactsSelector.innerHTML = "";

    if (cachedContacts.length === 0) {
        groupContactsSelector.innerHTML = `<div style="color:var(--text-muted); font-size:12px; padding:8px;">You need at least 1 accepted contact to create a group.</div>`;
        return;
    }

    cachedContacts.forEach(c => {
        const label = document.createElement("label");
        label.style.display = "flex";
        label.style.alignItems = "center";
        label.style.gap = "8px";
        label.style.padding = "6px 8px";
        label.style.cursor = "pointer";
        label.innerHTML = `
          <input type="checkbox" name="group-member" value="${escapeHtml(c.username)}">
          <span style="font-size:13px; font-weight:500;">${escapeHtml(c.display_name)} (@${escapeHtml(c.username)})</span>
        `;
        groupContactsSelector.appendChild(label);
    });
};

btnOpenCreateGroup.addEventListener("click", window.openCreateGroupModal);
btnCloseCreateGroup.addEventListener("click", () => {
    createGroupModal.style.display = "none";
});

btnSubmitCreateGroup.addEventListener("click", async () => {
    const groupName = groupNameInput.value.trim();
    if (!groupName) {
        alert("Please enter a group name");
        return;
    }

    const selectedMembers = Array.from(document.querySelectorAll("input[name='group-member']:checked")).map(cb => cb.value);

    try {
        const resp = await fetch(`/api/groups/create?token=${currentUser.token}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ group_name: groupName, members: selectedMembers }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || "Group creation failed");

        createGroupModal.style.display = "none";
        currentSidebarTab = "groups";
        tabGroups.classList.add("active");
        tabChats.classList.remove("active");
        await refreshAllData();
    } catch (e) {
        alert("Error: " + e.message);
    }
});

// 4. Security Fingerprint Modal
btnVerifySecurity.addEventListener("click", () => {
    if (activeChatType === "direct" && activeRecipientInfo && activeRecipientInfo.fingerprint) {
        modalFingerprint.textContent = activeRecipientInfo.fingerprint;
    } else {
        modalFingerprint.textContent = currentUser.fingerprint;
    }
    securityModal.style.display = "flex";
});

btnCloseSecurity.addEventListener("click", () => {
    securityModal.style.display = "none";
});

// =========================================================================
// WEBRTC P2P VOICE CALLING (Zero Server Bandwidth, Direct SRTP Audio)
// =========================================================================
const rtcConfig = {
    iceServers: [
        { urls: "stun:stun.l.google.com:19302" },
        { urls: "stun:stun1.l.google.com:19302" },
    ]
};

let currentCall = null;
let pendingCall = null;

async function startVoiceCall() {
    if (!activeRecipient) {
        alert("Select a contact or group first to start a call.");
        return;
    }
    if (currentCall) {
        alert("You are already in an active call.");
        return;
    }

    try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
        const callId = "call_" + crypto.randomUUID();
        const isGroup = (activeChatType === "group");

        const pc = new RTCPeerConnection(rtcConfig);
        stream.getTracks().forEach(track => pc.addTrack(track, stream));

        currentCall = {
            callId: callId,
            peer: activeRecipient,
            isGroup: isGroup,
            isCaller: true,
            pc: pc,
            localStream: stream,
            timerInterval: null,
            seconds: 0,
            isMuted: false,
        };

        pc.onicecandidate = (event) => {
            if (event.candidate && ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify({
                    type: "ice_candidate",
                    recipient: activeRecipient,
                    candidate: event.candidate,
                    call_id: callId,
                }));
            }
        };

        pc.ontrack = (event) => {
            if (remoteAudio && event.streams && event.streams[0]) {
                remoteAudio.srcObject = event.streams[0];
                remoteAudio.play().catch(e => console.warn("[TM-Call] Remote audio play:", e));
            }
        };

        pc.onconnectionstatechange = () => {
            if (pc.connectionState === "connected") {
                startCallTimer();
                activeCallPeerName.textContent = isGroup ? `Group: ${activeRecipientInfo.group_name}` : `@${activeRecipient}`;
            } else if (pc.connectionState === "disconnected" || pc.connectionState === "failed" || pc.connectionState === "closed") {
                terminateCall(false);
            }
        };

        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);

        if (isGroup) {
            ws.send(JSON.stringify({
                type: "group_call_join",
                group_id: activeRecipient,
            }));
        } else {
            ws.send(JSON.stringify({
                type: "call_offer",
                recipient: activeRecipient,
                sdp: offer.sdp,
                call_id: callId,
            }));
        }

        activeCallBar.style.display = "flex";
        activeCallPeerName.textContent = `Calling ${isGroup ? activeRecipientInfo.group_name : '@' + activeRecipient}...`;
        activeCallTimer.textContent = "00:00";
    } catch (e) {
        console.error("[TM-Call] Error starting call:", e);
        alert("Microphone access error: " + e.message);
        terminateCall(false);
    }
}

async function handleIncomingCall(data) {
    if (currentCall) {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({
                type: "call_reject",
                recipient: data.sender,
                call_id: data.call_id,
            }));
        }
        return;
    }

    pendingCall = data;
    incomingCallAvatar.textContent = data.sender.charAt(0).toUpperCase();
    incomingCallName.textContent = data.is_group ? `Group Call from @${data.sender}` : `@${data.sender}`;
    incomingCallModal.style.display = "flex";
    playRingtone();
}

btnDeclineCall.addEventListener("click", () => {
    stopRingtone();
    incomingCallModal.style.display = "none";
    if (pendingCall && ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({
            type: "call_reject",
            recipient: pendingCall.sender,
            call_id: pendingCall.call_id,
        }));
    }
    pendingCall = null;
});

btnAcceptCall.addEventListener("click", async () => {
    stopRingtone();
    incomingCallModal.style.display = "none";
    if (!pendingCall) return;

    const callData = pendingCall;
    pendingCall = null;

    try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
        const pc = new RTCPeerConnection(rtcConfig);
        stream.getTracks().forEach(track => pc.addTrack(track, stream));

        currentCall = {
            callId: callData.call_id,
            peer: callData.sender,
            isGroup: callData.is_group || false,
            isCaller: false,
            pc: pc,
            localStream: stream,
            timerInterval: null,
            seconds: 0,
            isMuted: false,
        };

        pc.onicecandidate = (event) => {
            if (event.candidate && ws && ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify({
                    type: "ice_candidate",
                    recipient: callData.sender,
                    candidate: event.candidate,
                    call_id: callData.call_id,
                }));
            }
        };

        pc.ontrack = (event) => {
            if (remoteAudio && event.streams && event.streams[0]) {
                remoteAudio.srcObject = event.streams[0];
                remoteAudio.play().catch(e => console.warn("[TM-Call] Audio play:", e));
            }
        };

        pc.onconnectionstatechange = () => {
            if (pc.connectionState === "connected") {
                startCallTimer();
                activeCallPeerName.textContent = `@${callData.sender}`;
            } else if (pc.connectionState === "disconnected" || pc.connectionState === "failed" || pc.connectionState === "closed") {
                terminateCall(false);
            }
        };

        await pc.setRemoteDescription(new RTCSessionDescription({ type: "offer", sdp: callData.sdp }));
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);

        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({
                type: "call_answer",
                recipient: callData.sender,
                sdp: answer.sdp,
                call_id: callData.call_id,
            }));
        }

        activeCallBar.style.display = "flex";
        activeCallPeerName.textContent = `@${callData.sender}`;
        activeCallTimer.textContent = "Connecting...";
    } catch (e) {
        console.error("[TM-Call] Error accepting call:", e);
        alert("Failed to connect audio: " + e.message);
        terminateCall(false);
    }
});

async function handleCallAnswer(data) {
    if (!currentCall || !currentCall.pc) return;
    try {
        await currentCall.pc.setRemoteDescription(new RTCSessionDescription({ type: "answer", sdp: data.sdp }));
        activeCallPeerName.textContent = `@${data.sender}`;
        startCallTimer();
    } catch (e) {
        console.error("[TM-Call] Error handling call answer:", e);
    }
}

async function handleIceCandidate(data) {
    if (!currentCall || !currentCall.pc || !data.candidate) return;
    try {
        await currentCall.pc.addIceCandidate(new RTCIceCandidate(data.candidate));
    } catch (e) {
        console.warn("[TM-Call] Error adding ICE candidate:", e);
    }
}

function handleCallEnded(data) {
    stopRingtone();
    if (incomingCallModal) incomingCallModal.style.display = "none";
    if (pendingCall && pendingCall.call_id === data.call_id) {
        pendingCall = null;
    }
    if (currentCall && (!data.call_id || currentCall.callId === data.call_id)) {
        terminateCall(false);
        if (data.type === "call_reject") {
            alert("Call declined.");
        }
    }
}

function startCallTimer() {
    if (!currentCall || currentCall.timerInterval) return;
    currentCall.seconds = 0;
    currentCall.timerInterval = setInterval(() => {
        if (!currentCall) return;
        currentCall.seconds++;
        const mins = String(Math.floor(currentCall.seconds / 60)).padStart(2, "0");
        const secs = String(currentCall.seconds % 60).padStart(2, "0");
        activeCallTimer.textContent = `${mins}:${secs}`;
    }, 1000);
}

function terminateCall(sendNotification = true) {
    stopRingtone();
    if (currentCall) {
        if (currentCall.timerInterval) {
            clearInterval(currentCall.timerInterval);
        }
        if (sendNotification && ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({
                type: "call_hangup",
                recipient: currentCall.peer,
                call_id: currentCall.callId,
            }));
            if (currentCall.isGroup) {
                ws.send(JSON.stringify({
                    type: "group_call_leave",
                    group_id: currentCall.peer,
                }));
            }
        }
        if (currentCall.localStream) {
            currentCall.localStream.getTracks().forEach(t => t.stop());
        }
        if (currentCall.pc) {
            try { currentCall.pc.close(); } catch (e) {}
        }
        currentCall = null;
    }
    if (remoteAudio) {
        remoteAudio.srcObject = null;
    }
    activeCallBar.style.display = "none";
    btnToggleMic.classList.remove("muted");
    btnToggleMic.textContent = "🎤";
}

btnHangupCall.addEventListener("click", () => terminateCall(true));

btnToggleMic.addEventListener("click", () => {
    if (!currentCall || !currentCall.localStream) return;
    currentCall.isMuted = !currentCall.isMuted;
    currentCall.localStream.getAudioTracks().forEach(track => {
        track.enabled = !currentCall.isMuted;
    });
    if (currentCall.isMuted) {
        btnToggleMic.classList.add("muted");
        btnToggleMic.textContent = "🔇";
    } else {
        btnToggleMic.classList.remove("muted");
        btnToggleMic.textContent = "🎤";
    }
});

btnStartCall.addEventListener("click", startVoiceCall);

// =========================================================================
// SINGLE-SESSION LOCKOUT & CROSS-TAB SYNC
// =========================================================================
if (btnRelogin) {
    btnRelogin.addEventListener("click", () => {
        if (sessionTerminatedModal) sessionTerminatedModal.style.display = "none";
        localStorage.clear();
        currentUser = null;
        if (appContainer) appContainer.style.display = "none";
        if (authModal) authModal.style.display = "flex";
    });
}

window.addEventListener("storage", (e) => {
    if (e.key === "tm_token" && !e.newValue && currentUser) {
        if (ws) {
            try { ws.close(4001); } catch (err) {}
            ws = null;
        }
        if (sessionTerminatedModal) sessionTerminatedModal.style.display = "flex";
        currentUser = null;
    }
});
