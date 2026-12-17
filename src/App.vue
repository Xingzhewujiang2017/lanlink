<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";

interface DeviceInfo {
  device_id: string;
  device_name: string;
  port: number;
  local_ip: string | null;
  recv_dir: string;
  config_path: string;
  app_version: string;
}
interface FirewallStatus {
  checked: boolean;
  rule_found: boolean;
  blocked: boolean;
  allow_count: number;
  block_count: number;
  detail: string;
  netsh_cmd: string;
  exe_path: string;
  stale_paths: string[];
}
interface NetStatus {
  peer_port: number;
  peer_listening: boolean;
  listen_error: string | null;
  admin_port: number;
  local_ip: string | null;
  firewall: FirewallStatus;
  mobile_pin: string;
  mobile_url: string | null;
  rate_limit: number;
}
interface Friend {
  id: string;
  name: string;
  remark: string;
  ip: string;
  port: number;
  last_seen: number;
  online: boolean;
}
interface Pending {
  id: string;
  name: string;
  ip: string;
  port: number;
  code: string;
  created_at: number;
}
interface Transfer {
  id: string;
  friend_id: string;
  name: string;
  size: number;
  state: string;
  done: number;
  ts: number;
  local_path: string | null;
  direction: string;
}
interface Message {
  id: number;
  friend_id: string;
  dir: string;
  body: string;
  ts: number;
  state: string;
}

const info = ref<DeviceInfo | null>(null);
const net = ref<NetStatus | null>(null);
const friends = ref<Friend[]>([]);
const pending = ref<Pending[]>([]);
const transfers = ref<Transfer[]>([]);
const err = ref("");
const msg = ref("");
const copied = ref("");
const selftest = ref("");
const addIp = ref("");
const addCode = ref("");
const fixing = ref(false);
const showAllFriends = ref(false);
const showAllIn = ref(false);
const showAllOut = ref(false);
const editing = ref<string | null>(null);
const editName = ref("");
/** 二次确认：值为 'f:<id>' / 't:<id>' / 'clear:in' / 'clear:out' 时显示确认按钮 */
const confirmDel = ref<string | null>(null);

// 聊天
const chatWith = ref<string | null>(null);
const chatMsgs = ref<Message[]>([]);
const chatInput = ref("");
const chatBox = ref<HTMLElement | null>(null);

// 拖拽
const dragPaths = ref<string[]>([]);
const dragFriend = ref("");

// 速率：按两次轮询的 done 差值算
const prevDone = new Map<string, { done: number; t: number }>();
const speeds = ref<Record<string, number>>({});

// 未读数：friend_id -> 条数
const unread = ref<Record<string, number>>({});
const autostart = ref(false);
const rateMbps = ref(0); // 0 = 不限
const showMobile = ref(false);
const logPath = ref("");
const loadingMore = ref(false);
let timer: number | undefined;

const FRIEND_PAGE = 6;
const XFER_PAGE = 5;

const incoming = computed(() => transfers.value.filter((t) => t.direction !== "out"));
const outgoing = computed(() => transfers.value.filter((t) => t.direction === "out"));
const friendsShown = computed(() =>
  showAllFriends.value ? friends.value : friends.value.slice(0, FRIEND_PAGE)
);
const inShown = computed(() => (showAllIn.value ? incoming.value : incoming.value.slice(0, XFER_PAGE)));
const outShown = computed(() => (showAllOut.value ? outgoing.value : outgoing.value.slice(0, XFER_PAGE)));

/** 人类可读大小：1400 B 不该显示成 0.0 MiB */
function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1048576).toFixed(1)} MiB`;
  return `${(n / 1073741824).toFixed(2)} GiB`;
}

function stateText(s: string): string {
  if (s === "done") return "已完成";
  if (s === "failed") return "失败";
  if (s === "downloading") return "传输中";
  if (s === "paused") return "已暂停";
  if (s === "interrupted") return "已中断";
  if (s === "canceled") return "已取消";
  if (s === "verifying") return "校验中";
  return "等待对方接收";
}

function stateClass(s: string): string {
  if (s === "done") return "ok";
  if (s === "failed" || s === "canceled") return "bad";
  if (s === "paused") return "warn";
  if (s === "interrupted") return "bad";
  return "warn";
}

/** 接收中的 offered 表示在排队等并发许可，别显示成「等待对方接收」 */
function stateText2(t: Transfer): string {
  if (t.direction !== "out" && t.state === "offered") return "排队中";
  return stateText(t.state);
}

function pct(t: Transfer): number {
  return Math.min(100, (t.done / Math.max(t.size, 1)) * 100);
}

/** 速率：用相邻两次轮询的 done 差算，UI 侧算不用后端记账 */
function computeSpeeds() {
  const now = Date.now();
  const out: Record<string, number> = {};
  for (const t of transfers.value) {
    const p = prevDone.get(t.id);
    if (p && now > p.t && t.done >= p.done && t.state === "downloading") {
      out[t.id] = ((t.done - p.done) * 1000) / (now - p.t);
    }
    prevDone.set(t.id, { done: t.done, t: now });
  }
  speeds.value = out;
}

function speedText(t: Transfer): string {
  const s = speeds.value[t.id] ?? 0;
  return s > 0 ? `${fmtSize(s)}/s` : "";
}

function etaText(t: Transfer): string {
  const s = speeds.value[t.id] ?? 0;
  if (s <= 0) return "";
  const left = Math.max(0, t.size - t.done) / s;
  if (left < 1) return "即将完成";
  if (left < 60) return `剩 ${Math.ceil(left)} 秒`;
  if (left < 3600) return `剩 ${Math.ceil(left / 60)} 分钟`;
  return `剩 ${(left / 3600).toFixed(1)} 小时`;
}

/** 接收侧的暂停/继续/取消（发送侧传字节，控制不了，故不显示） */
async function xferCtl(id: string, act: "pause" | "cancel" | "resume") {
  try {
    await admin(`/api/transfer/${act}`, { id });
    if (act === "cancel") confirmDel.value = null;
    await load();
  } catch (e) {
    msg.value = `操作失败：${String(e)}`;
  }
}

// ---------------- 聊天 ----------------

async function openChat(friendId: string) {
  chatWith.value = chatWith.value === friendId ? null : friendId;
  chatInput.value = "";
  if (chatWith.value) await loadChat();
}

async function loadChat() {
  if (!chatWith.value) return;
  try {
    chatMsgs.value = await invoke<Message[]>("get_messages", {
      friendId: chatWith.value,
      markRead: true,
    });
    await nextTick();
    if (chatBox.value) chatBox.value.scrollTop = chatBox.value.scrollHeight;
  } catch (e) {
    msg.value = `读消息失败：${String(e)}`;
  }
}

/** 加载更早的消息（往前翻） */
async function loadEarlier() {
  if (!chatWith.value || !chatMsgs.value.length || loadingMore.value) return;
  loadingMore.value = true;
  const firstId = chatMsgs.value[0].id;
  const box = chatBox.value;
  const prevHeight = box ? box.scrollHeight : 0;
  try {
    const older = await invoke<Message[]>("get_messages", {
      friendId: chatWith.value,
      markRead: false,
      beforeId: firstId,
    });
    if (older.length) {
      chatMsgs.value = [...older, ...chatMsgs.value];
      await nextTick();
      if (box) box.scrollTop = box.scrollHeight - prevHeight;
    } else {
      msg.value = "没有更早的消息了";
    }
  } catch (e) {
    msg.value = `加载失败：${String(e)}`;
  } finally {
    loadingMore.value = false;
  }
}

async function sendChat() {
  const body = chatInput.value.trim();
  if (!body || !chatWith.value) return;
  chatInput.value = "";
  try {
    await invoke("send_message", { friendId: chatWith.value, body });
    await loadChat();
  } catch (e) {
    msg.value = `发送失败：${String(e)}`;
    chatInput.value = body;
  }
}

function chatName(id: string): string {
  const f = friends.value.find((x) => x.id === id);
  return f ? f.remark || f.name : "好友";
}

function fmtTime(ts: number): string {
  const d = new Date(ts * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

// ---------------- 拖拽发送 ----------------

async function sendDropped() {
  if (!dragFriend.value || !dragPaths.value.length) return;
  msg.value = "正在登记拖入的文件…";
  try {
    const r = await invoke<{ sent: number; failed: string[] }>("send_files", {
      friendId: dragFriend.value,
      paths: dragPaths.value,
    });
    msg.value = r.failed.length
      ? `已发送 ${r.sent} 个，${r.failed.length} 个失败：${r.failed[0]}`
      : `已发送 ${r.sent} 个文件`;
    dragPaths.value = [];
    await load();
  } catch (e) {
    msg.value = `发送失败：${String(e)}`;
  }
}

async function admin(path: string, body?: unknown) {
  const token = await invoke<string>("get_admin_token");
  const port = net.value?.admin_port;
  if (!port) throw new Error("admin 端口未知");
  const r = await fetch(`http://127.0.0.1:${port}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { "x-ll-admin": token, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
  return j;
}

async function load() {
  try {
    info.value = await invoke<DeviceInfo>("get_device_info");
    net.value = await invoke<NetStatus>("get_net_status");
    friends.value = await invoke<Friend[]>("get_friends");
    pending.value = await invoke<Pending[]>("get_pending_pairs");
    transfers.value = await invoke<Transfer[]>("get_transfers");
    const un = await invoke<[string, number][]>("get_unread");
    unread.value = Object.fromEntries(un);
    computeSpeeds();
    if (chatWith.value) await loadChat();
  } catch (e) {
    err.value = String(e);
  }
}

async function copy(text: string, tag: string) {
  await navigator.clipboard.writeText(text);
  copied.value = tag;
  setTimeout(() => (copied.value = ""), 1200);
}

async function fixFw() {
  fixing.value = true;
  msg.value = "已发起提权，请在弹窗里点「是」…";
  try {
    const detail = await invoke<string>("fix_firewall");
    await load();
    if (net.value?.firewall.rule_found) {
      msg.value = `已放行：${detail}`;
    } else {
      msg.value =
        "规则仍未生效：多半是 UAC 弹窗被拒绝或本机不允许提权。请复制下面的命令，用管理员 PowerShell 执行一次。";
    }
  } catch (e) {
    msg.value = `放行失败：${String(e)}`;
  } finally {
    fixing.value = false;
  }
}

async function pingSelf() {
  if (!net.value || !info.value) return;
  const url = `http://${info.value.local_ip ?? "127.0.0.1"}:${net.value.peer_port}/api/ping`;
  const t0 = performance.now();
  try {
    const r = await fetch(url, { cache: "no-store" });
    const j = await r.json();
    selftest.value = `OK ${Math.round(performance.now() - t0)}ms · port=${j.port}`;
  } catch (e) {
    selftest.value = `失败：${String(e)}`;
  }
}

function randCode() {
  addCode.value = String(Math.floor(100000 + Math.random() * 900000));
}

async function startPair() {
  msg.value = "";
  try {
    const j = await admin("/api/pair/start", { ip: addIp.value.trim(), code: addCode.value.trim() });
    msg.value = `已向 ${j.peer?.name ?? addIp.value} 发出请求，请对方核对配对码后同意`;
    await load();
  } catch (e) {
    msg.value = `失败：${String(e)}`;
  }
}

async function acceptPair(id: string) {
  msg.value = "";
  try {
    await admin("/api/pair/accept", { id });
    msg.value = "已添加好友";
    await load();
  } catch (e) {
    msg.value = `失败：${String(e)}`;
  }
}

async function refreshAddr(id: string) {
  msg.value = "正在探测对方端口…";
  try {
    const r = await admin("/api/friend/refresh", { id });
    msg.value = `已更新为端口 ${r.port}`;
    await load();
  } catch (e) {
    msg.value = `刷新失败：${String(e)}`;
  }
}

function startEdit(f: Friend) {
  editing.value = f.id;
  editName.value = f.remark || f.name;
}

async function saveRemark(f: Friend) {
  try {
    await admin("/api/friend/remark", { id: f.id, remark: editName.value.trim() });
    editing.value = null;
    await load();
  } catch (e) {
    msg.value = `备注保存失败：${String(e)}`;
  }
}

async function deleteFriend(id: string) {
  try {
    await admin("/api/friend/delete", { id });
    confirmDel.value = null;
    await load();
    msg.value = "已删除好友";
  } catch (e) {
    msg.value = `删除失败：${String(e)}`;
  }
}

async function deleteTransfer(id: string) {
  try {
    await admin("/api/transfer/delete", { id });
    confirmDel.value = null;
    await load();
  } catch (e) {
    msg.value = `删除失败：${String(e)}`;
  }
}

async function clearTransfers(dir: string) {
  try {
    const r = await admin("/api/transfers/clear", { dir });
    confirmDel.value = null;
    await load();
    msg.value = `已清空 ${r.deleted} 条记录（磁盘文件未删除）`;
  } catch (e) {
    msg.value = `清空失败：${String(e)}`;
  }
}

async function sendFolderTo(friendId: string) {
  msg.value = "";
  try {
    const dir = await invoke<string | null>("pick_folder");
    if (!dir) return;
    msg.value = `正在登记文件夹 ${dir.split(/[\/]/).pop()}…`;
    const r = await invoke<{ sent: number; failed: string[] }>("send_folder", {
      friendId,
      path: dir,
    });
    msg.value = r.failed.length
      ? `已发送 ${r.sent} 个，${r.failed.length} 个失败：${r.failed[0]}`
      : `已发送文件夹里的 ${r.sent} 个文件`;
    await load();
  } catch (e) {
    msg.value = `发送失败：${String(e)}`;
  }
}

/** 全部暂停 / 全部取消（接收侧） */
async function bulk(act: "pause" | "cancel") {
  const list = incoming.value.filter((t) =>
    act === "pause" ? t.state === "downloading" || t.state === "offered" : ["downloading", "offered", "paused"].includes(t.state)
  );
  if (!list.length) {
    msg.value = act === "pause" ? "没有正在进行的接收" : "没有可取消的接收";
    return;
  }
  for (const t of list) {
    try {
      await admin(`/api/transfer/${act}`, { id: t.id });
    } catch (e) {
      msg.value = `操作失败：${String(e)}`;
    }
  }
  await load();
  msg.value = act === "pause" ? `已暂停 ${list.length} 个` : `已取消 ${list.length} 个`;
}

/** 发送侧「重新发送」：中断/失败的记录用原路径再发一次 */
async function resend(t: Transfer) {
  if (!t.local_path) return;
  try {
    await invoke("send_file", { friendId: t.friend_id, path: t.local_path });
    await load();
  } catch (e) {
    msg.value = `重发失败：${String(e)}`;
  }
}

async function toggleAutostart() {
  try {
    autostart.value = await invoke<boolean>("set_autostart", { enabled: !autostart.value });
    msg.value = autostart.value ? "已开启开机自启（最小化到托盘）" : "已关闭开机自启";
  } catch (e) {
    msg.value = `设置失败：${String(e)}`;
  }
}

async function setRate(mbps: number) {
  rateMbps.value = mbps;
  try {
    await invoke<number>("set_rate", { bytesPerSec: mbps === 0 ? 0 : mbps * 1024 * 1024 });
    msg.value = mbps === 0 ? "已取消限速" : `接收限速 ${mbps} MB/s`;
  } catch (e) {
    msg.value = `设置失败：${String(e)}`;
  }
}

async function sendTo(friendId: string) {
  msg.value = "";
  try {
    const paths = await invoke<string[]>("pick_files");
    if (!paths.length) return;
    if (paths.length === 1) {
      const r = await invoke<{ xfer_id: string; size: number }>("send_file", {
        friendId,
        path: paths[0],
      });
      msg.value = `已发送 ${paths[0].split(/[\\/]/).pop()}（${fmtSize(r.size)}），等对方接收`;
    } else {
      msg.value = `正在登记 ${paths.length} 个文件…`;
      const r = await invoke<{ sent: number; failed: string[] }>("send_files", {
        friendId,
        paths,
      });
      msg.value = r.failed.length
        ? `已发送 ${r.sent} 个，${r.failed.length} 个失败：${r.failed[0]}`
        : `已发送 ${r.sent} 个文件，等对方接收（对方同时最多拉 3 个）`;
    }
    await load();
  } catch (e) {
    msg.value = `发送失败：${String(e)}`;
  }
}

async function openFolder(p: string) {
  try {
    await invoke("open_path", { path: p });
  } catch (e) {
    msg.value = `打开失败：${String(e)}（路径：${p}）`;
  }
}

const peerAddr = computed(() => {
  if (!net.value) return "—";
  return `${net.value.local_ip ?? "0.0.0.0"}:${net.value.peer_port}`;
});

onMounted(async () => {
  load();
  invoke<boolean>("get_autostart")
    .then((v) => (autostart.value = v))
    .catch(() => {});
  invoke<number>("get_rate")
    .then((v) => (rateMbps.value = Math.round(v / 1048576)))
    .catch(() => {});
  invoke<string>("get_log_path")
    .then((p) => (logPath.value = p))
    .catch(() => {});
  timer = window.setInterval(load, 2000);
  try {
    await getCurrentWebview().onDragDropEvent((e) => {
      if (e.payload.type === "drop") {
        dragPaths.value = e.payload.paths;
        if (!dragFriend.value && friends.value.length) dragFriend.value = friends.value[0].id;
      }
    });
  } catch (e) {
    // 拖拽事件注册失败不影响其它功能
    console.warn("拖拽注册失败", e);
  }
});
// 界面上的提示/报错也写进日志文件（方便用户把文件发过来定位）
watch(msg, (v) => {
  if (v) invoke("ui_log", { level: "UI", msg: v }).catch(() => {});
});
watch(err, (v) => {
  if (v) invoke("ui_log", { level: "UI-ERR", msg: v }).catch(() => {});
});

onUnmounted(() => window.clearInterval(timer));
</script>

<template>
  <main class="app">
    <header>
      <h1>LanLink</h1>
      <span class="ver">v{{ info?.app_version ?? "—" }}</span>
      <span class="me">{{ info?.device_name }} · {{ peerAddr }}</span>
    </header>

    <p v-if="err" class="err">读取状态失败：{{ err }}</p>
    <p v-if="msg" class="msg">{{ msg }}</p>

    <section class="card">
      <h2>
        好友 <em>{{ friends.length }}</em>
        <button v-if="friends.length > FRIEND_PAGE" class="link" @click="showAllFriends = !showAllFriends">
          {{ showAllFriends ? "收起" : "展开全部" }}
        </button>
      </h2>
      <p v-if="!friends.length" class="empty">还没有好友。填对方 IP 和 6 位配对码，让对方核对后同意。</p>
      <ul class="list">
        <li v-for="f in friendsShown" :key="f.id">
          <span class="dot" :class="f.online ? 'on' : 'off'"></span>
          <template v-if="editing === f.id">
            <input v-model="editName" class="inline-edit" @keyup.enter="saveRemark(f)" />
            <button class="btn sm" @click="saveRemark(f)">保存</button>
            <button class="btn sm" @click="editing = null">取消</button>
          </template>
          <template v-else>
            <span class="fname">{{ f.remark || f.name }}</span>
            <span v-if="f.remark" class="small dim">（{{ f.name }}）</span>
            <span class="mono small dim">{{ f.ip }}:{{ f.port }}</span>
            <span class="small" :class="f.online ? 'ok' : 'dim'">{{ f.online ? "在线" : "离线" }}</span>
            <span class="actions">
              <button class="btn sm" :class="{ on: chatWith === f.id }" @click="openChat(f.id)">
                聊天<span v-if="unread[f.id]" class="badge">{{ unread[f.id] }}</span>
              </button>
              <button class="btn sm" @click="sendTo(f.id)">发送文件</button>
              <button class="btn sm" @click="sendFolderTo(f.id)" title="发送整个文件夹（保留目录结构）">文件夹</button>
              <button class="btn sm" @click="startEdit(f)" title="修改备注名">备注</button>
              <button class="btn sm" @click="refreshAddr(f.id)" title="对方重启后端口可能变了">刷新</button>
              <template v-if="confirmDel === 'f:' + f.id">
                <button class="btn sm danger" @click="deleteFriend(f.id)">确认删除</button>
                <button class="btn sm" @click="confirmDel = null">取消</button>
              </template>
              <button v-else class="btn sm" @click="confirmDel = 'f:' + f.id">删除</button>
            </span>
          </template>
        </li>
      </ul>
    </section>

    <section class="card">
      <h2>添加好友</h2>
      <div class="form">
        <input v-model="addIp" placeholder="对方 IP（可带端口，如 192.168.1.9:46000）" />
        <input v-model="addCode" class="code" maxlength="6" placeholder="6 位配对码" />
        <button class="btn" @click="randCode">随机</button>
        <button class="btn primary" @click="startPair">发送请求</button>
      </div>
      <p class="hint">
        配对码自己定，当面告诉对方；对方界面会显示同一个码，核对一致再同意。只填 IP 也行——会自动扫描对方端口。
      </p>
    </section>

    <section v-if="pending.length" class="card warncard">
      <h2>待确认请求 <em>{{ pending.length }}</em></h2>
      <ul class="list">
        <li v-for="p in pending" :key="p.id">
          <span class="fname">{{ p.name }}</span>
          <span class="mono small dim">{{ p.ip }}</span>
          <span class="mono code-badge">配对码 {{ p.code }}</span>
          <button class="btn primary" @click="acceptPair(p.id)">同意</button>
        </li>
      </ul>
    </section>

    <section v-if="incoming.length" class="card">
      <h2>
        接收 <em>{{ incoming.length }}</em>
        <button v-if="incoming.length > XFER_PAGE" class="link" @click="showAllIn = !showAllIn">
          {{ showAllIn ? "收起" : "展开全部" }}
        </button>
        <button v-if="incoming.length" class="link" @click="bulk('pause')">全部暂停</button>
        <button v-if="incoming.length" class="link danger-link" @click="bulk('cancel')">全部取消</button>
        <button
          v-if="incoming.length"
          class="link danger-link"
          @click="confirmDel === 'clear:in' ? clearTransfers('in') : (confirmDel = 'clear:in')"
        >
          {{ confirmDel === "clear:in" ? "确认清空？" : "清空记录" }}
        </button>
      </h2>
      <ul class="xfer">
        <li v-for="t in inShown" :key="t.id">
          <div class="xline">
            <span class="fname">{{ t.name }}</span>
            <span class="small dim">{{ fmtSize(t.size) }}</span>
            <span class="small" :class="stateClass(t.state)">{{ stateText2(t) }}</span>
            <span class="grow"></span>
            <button v-if="t.local_path" class="btn sm" @click="openFolder(t.local_path!)" :title="t.local_path">
              打开文件夹
            </button>
            <template v-if="confirmDel === 't:' + t.id">
              <button class="btn sm danger" @click="deleteTransfer(t.id)">确认</button>
              <button class="btn sm" @click="confirmDel = null">取消</button>
            </template>
            <button v-else class="btn sm" @click="confirmDel = 't:' + t.id" title="删除这条记录（磁盘文件不删）">
              ✕
            </button>
          </div>
          <div class="xline">
            <span class="bar"><i :style="{ width: pct(t) + '%' }"></i></span>
            <span class="small dim mono">{{ fmtSize(t.done) }} / {{ fmtSize(t.size) }}</span>
            <span v-if="speedText(t)" class="small dim mono">{{ speedText(t) }}</span>
            <span v-if="etaText(t)" class="small dim">{{ etaText(t) }}</span>
            <span class="grow"></span>
            <template v-if="t.state === 'downloading'">
              <button class="btn sm" @click="xferCtl(t.id, 'pause')">暂停</button>
              <button class="btn sm danger" @click="xferCtl(t.id, 'cancel')">取消</button>
            </template>
            <template v-else-if="t.state === 'paused' || t.state === 'interrupted'">
              <button class="btn sm primary" @click="xferCtl(t.id, 'resume')">继续</button>
              <button class="btn sm danger" @click="xferCtl(t.id, 'cancel')">取消</button>
            </template>
          </div>
          <div v-if="t.local_path" class="path mono small dim" :title="t.local_path">{{ t.local_path }}</div>
        </li>
      </ul>
    </section>

    <section v-if="outgoing.length" class="card">
      <h2>
        发送 <em>{{ outgoing.length }}</em>
        <button v-if="outgoing.length > XFER_PAGE" class="link" @click="showAllOut = !showAllOut">
          {{ showAllOut ? "收起" : "展开全部" }}
        </button>
        <button
          v-if="outgoing.length"
          class="link danger-link"
          @click="confirmDel === 'clear:out' ? clearTransfers('out') : (confirmDel = 'clear:out')"
        >
          {{ confirmDel === "clear:out" ? "确认清空？" : "清空记录" }}
        </button>
      </h2>
      <ul class="xfer">
        <li v-for="t in outShown" :key="t.id">
          <div class="xline">
            <span class="fname">{{ t.name }}</span>
            <span class="small dim">{{ fmtSize(t.size) }}</span>
            <span class="small" :class="stateClass(t.state)">{{ stateText2(t) }}</span>
            <span class="grow"></span>
            <button v-if="t.local_path" class="btn sm" @click="openFolder(t.local_path!)" :title="t.local_path">
              打开所在文件夹
            </button>
            <button
              v-if="(t.state === 'interrupted' || t.state === 'failed' || t.state === 'canceled') && t.local_path"
              class="btn sm primary"
              @click="resend(t)"
            >
              重新发送
            </button>
            <template v-if="confirmDel === 't:' + t.id">
              <button class="btn sm danger" @click="deleteTransfer(t.id)">确认</button>
              <button class="btn sm" @click="confirmDel = null">取消</button>
            </template>
            <button v-else class="btn sm" @click="confirmDel = 't:' + t.id" title="删除这条记录（磁盘文件不删）">
              ✕
            </button>
          </div>
          <div class="xline">
            <span class="bar"><i :style="{ width: pct(t) + '%' }"></i></span>
            <span class="small dim mono">{{ fmtSize(t.done) }} / {{ fmtSize(t.size) }}</span>
          </div>
          <div v-if="t.local_path" class="path mono small dim" :title="t.local_path">源文件：{{ t.local_path }}</div>
        </li>
      </ul>
    </section>

    <section v-if="net" class="card">
      <h2>网络</h2>
      <div class="row">
        <span class="k">对等面</span>
        <span class="v mono">
          <b :class="net.peer_listening ? 'ok' : 'bad'">{{ net.peer_listening ? "● 监听中" : "● 未监听" }}</b>
          &nbsp;{{ peerAddr }}
        </span>
      </div>
      <div class="row">
        <span class="k">管理面</span>
        <span class="v mono small">127.0.0.1:{{ net.admin_port }}（仅本机）</span>
      </div>
      <div class="row">
        <span class="k">防火墙</span>
        <span class="v small" :class="net.firewall.rule_found ? 'ok' : 'warn'">
          {{ net.firewall.checked ? net.firewall.detail : "自检中…" }}
        </span>
      </div>
      <div v-if="net.firewall.checked && !net.firewall.rule_found" class="row">
        <span class="k">放行</span>
        <span class="v">
          <button class="btn primary" :disabled="fixing" @click="fixFw">
            {{ fixing ? "等待 UAC…" : "一键放行（弹一次 UAC）" }}
          </button>
          <span class="small dim">　UAC 不可用就手动执行下面那条命令</span>
        </span>
      </div>
      <div v-if="net.firewall.checked && !net.firewall.rule_found" class="row">
        <span class="k">命令</span>
        <span class="v">
          <code class="cmdbox" @click="copy(net.firewall.netsh_cmd, 'netsh')" :title="net.firewall.netsh_cmd">
            {{ net.firewall.netsh_cmd }}<em>{{ copied === "netsh" ? "已复制" : "点击复制" }}</em>
          </code>
          <span class="small dim">管理员 PowerShell 里粘贴执行；程序路径变了要重新执行一次</span>
        </span>
      </div>
      <div v-if="net.firewall.checked && net.firewall.rule_found && net.firewall.stale_paths.length" class="row">
        <span class="k">旧规则</span>
        <span class="v small">
          <span class="dim">有 {{ net.firewall.stale_paths.length }} 条规则指向旧安装位置（{{ net.firewall.stale_paths[0] }}）</span>
          <button class="btn sm" :disabled="fixing" @click="fixFw">
            {{ fixing ? "等待 UAC…" : "改为当前路径" }}
          </button>
        </span>
      </div>
      <div class="row">
        <span class="k">自测</span>
        <span class="v">
          <button class="btn" @click="pingSelf">ping 自己</button>
          <span v-if="selftest" class="mono small" :class="selftest.startsWith('OK') ? 'ok' : 'bad'">
            &nbsp;{{ selftest }}
          </span>
        </span>
      </div>
      <div class="row">
        <span class="k">开机自启</span>
        <span class="v">
          <label class="chk">
            <input type="checkbox" :checked="autostart" @change="toggleAutostart" />
            开机后自动在托盘运行（免管理员）
          </label>
        </span>
      </div>
      <div class="row">
        <span class="k">接收限速</span>
        <span class="v">
          <select class="sel" :value="rateMbps" @change="setRate(Number(($event.target as HTMLSelectElement).value))">
            <option :value="0">不限速</option>
            <option :value="10">10 MB/s</option>
            <option :value="30">30 MB/s</option>
            <option :value="60">60 MB/s</option>
            <option :value="100">100 MB/s</option>
          </select>
          <span class="small dim">　千兆网满速会跑满，同事要上网时建议限一下</span>
        </span>
      </div>
      <div class="row">
        <span class="k">浏览器</span>
        <span class="v small">
          <button class="btn sm" @click="showMobile = !showMobile">{{ showMobile ? "收起" : "浏览器打开" }}</button>
          <template v-if="showMobile">
            <div class="mono small" style="margin-top:6px">
              地址：<b class="ok">{{ net.mobile_url ?? "（本机没连网）" }}</b>
              <button class="link" v-if="net.mobile_url" @click="copy(net.mobile_url!, 'murl')">
                {{ copied === "murl" ? "已复制" : "复制" }}
              </button>
            </div>
            <div class="mono small" style="margin-top:4px">
              PIN：<b class="warn" style="font-size:16px;letter-spacing:3px">{{ net.mobile_pin }}</b>
              <button class="link" @click="copy(net.mobile_pin, 'mpin')">
                {{ copied === "mpin" ? "已复制" : "复制" }}
              </button>
            </div>
            <div class="dim" style="margin-top:4px">同一局域网内的浏览器打开上面地址，输 PIN 即可收发文件。PIN 每次启动都会变。</div>
          </template>
        </span>
      </div>
      <div class="row">
        <span class="k">日志</span>
        <span class="v small">
          <span class="mono dim" style="word-break:break-all">{{ logPath || "（未初始化）" }}</span>
          <button class="btn sm" @click="openFolder(logPath)" :disabled="!logPath">打开日志</button>
          <button class="link" v-if="logPath" @click="copy(logPath, 'logp')">{{ copied === "logp" ? "已复制" : "复制路径" }}</button>
        </span>
      </div>
      <div class="row">
        <span class="k">设备 ID</span>
        <span class="v mono small id" @click="copy(info!.device_id, 'id')">
          {{ info?.device_id }}<em>{{ copied === "id" ? "已复制" : "复制" }}</em>
        </span>
      </div>
    </section>
  </main>

  <!-- 拖拽进来的文件：选个好友再发 -->
  <div v-if="dragPaths.length" class="dropbar">
    <b>拖入 {{ dragPaths.length }} 个文件</b>
    <span class="small dim">{{ dragPaths[0].split(/[\\/]/).pop() }}{{ dragPaths.length > 1 ? " 等" : "" }}</span>
    <select v-model="dragFriend" class="sel">
      <option v-for="f in friends" :key="f.id" :value="f.id">{{ f.remark || f.name }}</option>
    </select>
    <button class="btn primary" :disabled="!dragFriend" @click="sendDropped">发送</button>
    <button class="btn" @click="dragPaths = []">取消</button>
  </div>

  <!-- 聊天面板 -->
  <div v-if="chatWith" class="chatpane">
    <div class="chathead">
      <b>{{ chatName(chatWith) }}</b>
      <button class="link" @click="chatWith = null">关闭</button>
    </div>
    <div ref="chatBox" class="chatbody">
      <div v-if="chatMsgs.length" class="more">
        <button class="link" :disabled="loadingMore" @click="loadEarlier">
          {{ loadingMore ? "加载中…" : "加载更早的消息" }}
        </button>
      </div>
      <p v-if="!chatMsgs.length" class="empty">还没有消息，说点什么。</p>
      <div v-for="m in chatMsgs" :key="m.id" class="bubble" :class="m.dir === 'out' ? 'me' : 'them'">
        <div class="body">{{ m.body }}</div>
        <div class="time">{{ fmtTime(m.ts) }}</div>
      </div>
    </div>
    <div class="chatform">
      <input
        v-model="chatInput"
        placeholder="输入消息，回车发送"
        @keyup.enter="sendChat"
      />
      <button class="btn primary" @click="sendChat">发送</button>
    </div>
  </div>
</template>

<style>
:root {
  --bg: #12141a;
  --card: #1b1f28;
  --line: #2a3040;
  --fg: #e6e9ef;
  --dim: #8b93a7;
  --accent: #4f8cff;
  --ok: #35c07a;
  --bad: #ff6b7a;
  --warn: #ffc857;
  font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
  color: var(--fg);
  background: var(--bg);
  font-synthesis: none;
  -webkit-font-smoothing: antialiased;
}
* { box-sizing: border-box; }
body { margin: 0; }
.app { max-width: 900px; margin: 0 auto; padding: 20px 18px 36px; }
header { display: flex; align-items: baseline; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
h1 { font-size: 22px; margin: 0; }
.ver { color: var(--dim); font-size: 12px; }
.me { margin-left: auto; color: var(--dim); font-size: 12.5px; font-family: "Cascadia Mono", Consolas, monospace; }
h2 { font-size: 13px; color: var(--dim); font-weight: 600; margin: 0 0 10px; display: flex; gap: 8px; align-items: center; }
h2 em { font-style: normal; color: var(--accent); }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px; margin-bottom: 12px; }
.warncard { border-color: #6a5520; background: #241f14; }
.row { display: flex; gap: 12px; padding: 7px 0; border-bottom: 1px solid var(--line); align-items: baseline; }
.row:last-child { border-bottom: none; }
.k { color: var(--dim); font-size: 13px; min-width: 64px; }
.v { font-size: 13.5px; word-break: break-all; }
.small { font-size: 12.5px; }
.dim { color: var(--dim); }
.mono { font-family: "Cascadia Mono", Consolas, monospace; }
.ok { color: var(--ok); }
.bad { color: var(--bad); }
.warn { color: var(--warn); }
.empty { color: var(--dim); font-size: 13px; margin: 0; }
.list { list-style: none; margin: 0; padding: 0; }
.list li { display: flex; align-items: center; gap: 9px; padding: 8px 0; border-bottom: 1px solid var(--line); flex-wrap: wrap; }
.list li:last-child { border-bottom: none; }
.dot { width: 9px; height: 9px; border-radius: 50%; flex: 0 0 auto; }
.dot.on { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
.dot.off { background: #3a4353; }
.fname { font-size: 14px; }
.actions { margin-left: auto; display: flex; gap: 6px; }
.grow { flex: 1 1 auto; }
.form { display: flex; gap: 8px; flex-wrap: wrap; }
input {
  background: #12141a; color: var(--fg); border: 1px solid var(--line);
  border-radius: 7px; padding: 8px 10px; font-size: 13px; flex: 1 1 200px; min-width: 0;
}
input.code { flex: 0 0 110px; font-family: "Cascadia Mono", Consolas, monospace; letter-spacing: 2px; }
.inline-edit { flex: 1 1 160px; }
.btn { background: #262c39; color: var(--fg); border: 1px solid var(--line); border-radius: 7px; padding: 8px 14px; font-size: 13px; cursor: pointer; }
.btn:hover { border-color: var(--accent); }
.btn.primary { background: #2b4a86; border-color: #3c63ad; }
.btn.sm { padding: 4px 10px; font-size: 12px; }
.btn.danger { background: #5a2530; border-color: #8a3a48; color: #ffc9d1; }
.btn.danger:hover { border-color: var(--bad); }
.danger-link { color: var(--bad); }
.link { background: none; border: none; color: var(--accent); font-size: 12px; cursor: pointer; padding: 0; }
.code-badge { color: var(--warn); font-size: 12.5px; }
.badge {
  display: inline-block; min-width: 16px; height: 16px; line-height: 16px;
  padding: 0 4px; margin-left: 5px; border-radius: 8px;
  background: var(--bad); color: #fff; font-size: 10.5px; text-align: center;
}
.more { text-align: center; padding: 4px 0 8px; }
.chk { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; cursor: pointer; }
.chk input { width: auto; flex: 0 0 auto; }
.xfer { list-style: none; margin: 0; padding: 0; }
.xfer li { padding: 8px 0; border-bottom: 1px solid var(--line); }
.xfer li:last-child { border-bottom: none; }
.xline { display: flex; align-items: center; gap: 10px; }
.bar { flex: 1 1 auto; height: 5px; background: #12141a; border-radius: 3px; overflow: hidden; min-width: 80px; }
.bar i { display: block; height: 100%; background: var(--accent); transition: width 0.3s; }
.path { margin-top: 4px; word-break: break-all; }
.cmdbox {
  display: block; margin-top: 4px; padding: 8px 10px;
  background: #12141a; border: 1px solid var(--line); border-radius: 6px;
  font-family: "Cascadia Mono", Consolas, monospace; font-size: 11.5px; line-height: 1.5;
  color: var(--warn); white-space: pre-wrap; word-break: break-all;
  cursor: pointer; user-select: all;
}
.cmdbox em { display: block; font-style: normal; font-size: 10.5px; color: var(--dim); margin-top: 4px; }
.hint { color: var(--dim); font-size: 12px; margin: 10px 0 0; }
.msg { background: #1b2a22; border: 1px solid #2c5b40; color: #a8e6c1; padding: 9px 12px; border-radius: 8px; font-size: 13px; }
.err { background: #3a1d22; border: 1px solid #7a2f3a; color: #ffb3bd; padding: 9px 12px; border-radius: 8px; font-size: 13px; }
/* 拖拽提示条 */
.dropbar {
  position: fixed; left: 50%; transform: translateX(-50%); bottom: 18px;
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  background: #202737; border: 1px solid var(--accent); border-radius: 10px;
  padding: 10px 14px; box-shadow: 0 8px 24px rgba(0,0,0,.45); z-index: 40;
  font-size: 13px; max-width: min(720px, 94vw);
}
.sel {
  background: #12141a; color: var(--fg); border: 1px solid var(--line);
  border-radius: 7px; padding: 7px 9px; font-size: 13px;
}
.btn.on { background: #2b4a86; border-color: #3c63ad; }

/* 聊天面板 */
.chatpane {
  position: fixed; right: 18px; bottom: 18px; width: 360px; max-width: 94vw;
  height: 460px; max-height: 78vh; display: flex; flex-direction: column;
  background: var(--card); border: 1px solid var(--line); border-radius: 12px;
  box-shadow: 0 12px 34px rgba(0,0,0,.5); z-index: 50; overflow: hidden;
}
.chathead {
  display: flex; align-items: center; justify-content: space-between;
  padding: 10px 12px; border-bottom: 1px solid var(--line); font-size: 13.5px;
}
.chatbody { flex: 1 1 auto; overflow-y: auto; padding: 10px 12px; }
.bubble { max-width: 82%; margin-bottom: 8px; }
.bubble .body {
  padding: 7px 10px; border-radius: 10px; font-size: 13px; line-height: 1.45;
  white-space: pre-wrap; word-break: break-word;
}
.bubble.them .body { background: #232a37; border: 1px solid var(--line); }
.bubble.me { margin-left: auto; }
.bubble.me .body { background: #2b4a86; }
.bubble .time { font-size: 10.5px; color: var(--dim); margin-top: 3px; }
.bubble.me .time { text-align: right; }
.chatform { display: flex; gap: 8px; padding: 10px 12px; border-top: 1px solid var(--line); }
.chatform input { flex: 1 1 auto; }

@media (max-width: 560px) {
  .app { padding: 14px 10px 28px; }
  .chatpane { right: 8px; left: 8px; width: auto; bottom: 8px; height: 62vh; }
  .row { flex-direction: column; gap: 3px; }
  .k { min-width: 0; }
  .actions { margin-left: 0; width: 100%; }
}
</style>
