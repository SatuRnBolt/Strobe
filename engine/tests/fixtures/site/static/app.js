const BASE = "/api";

async function apiRequest(method, path, body) {
  const options = {
    method,
    headers: { Accept: "application/json" },
  };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(BASE + path, options);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
}

async function bootstrapSession() {
  try {
    const data = await apiRequest("GET", "/session/bootstrap");
    document.body.dataset.user = data.user.id;
  } catch (error) {
    document.body.dataset.sessionError = "1";
  }
}

const metricValue = document.getElementById("metric-value");
const quickResults = document.getElementById("quick-results");
const quickSearch = document.getElementById("quick-search");
const notificationDialog = document.getElementById("notification-dialog");

async function loadMetrics(tab) {
  if (!metricValue) return;
  try {
    const data = await apiRequest("GET", "/dashboard/metrics?tab=" + encodeURIComponent(tab));
    metricValue.textContent = `${tab}: ${data.value}`;
  } catch (error) {
    metricValue.textContent = "指标加载失败";
  }
}

for (const tab of document.querySelectorAll('[role="tab"]')) {
  tab.addEventListener("click", () => {
    for (const other of document.querySelectorAll('[role="tab"]')) {
      other.setAttribute("aria-selected", other === tab ? "true" : "false");
    }
    loadMetrics(tab.dataset.tab || "sales");
  });
}

const reload = document.getElementById("reload-metrics");
if (reload) {
  reload.addEventListener("click", () => loadMetrics("sales"));
}

const openNotifications = document.getElementById("open-notifications");
if (openNotifications && notificationDialog) {
  openNotifications.addEventListener("click", async () => {
    try {
      const data = await apiRequest("GET", "/notifications?unread=true");
      document.getElementById("notification-text").textContent =
        `${data.unread} 条未读：${data.items.map((item) => item.title).join("、")}`;
      notificationDialog.hidden = false;
    } catch (error) {
      notificationDialog.hidden = false;
      document.getElementById("notification-text").textContent = "通知加载失败";
    }
  });
}

const closeNotifications = document.getElementById("close-notifications");
if (closeNotifications && notificationDialog) {
  closeNotifications.addEventListener("click", () => {
    notificationDialog.hidden = true;
  });
}

if (quickSearch) {
  quickSearch.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = document.getElementById("quick-q");
    const q = (input.value || "").trim();
    quickResults.innerHTML = "";
    if (q.length < 2) {
      quickResults.innerHTML = "<li>关键词至少 2 个字符</li>";
      return;
    }
    try {
      const data = await apiRequest("GET", "/items?q=" + encodeURIComponent(q));
      for (const item of data.items) {
        const row = document.createElement("li");
        const link = document.createElement("a");
        link.href = `/items/${item.id}`;
        link.textContent = `${item.name} (${item.id})`;
        row.appendChild(link);
        quickResults.appendChild(row);
      }
    } catch (error) {
      quickResults.innerHTML = "<li>搜索失败</li>";
    }
  });
}

// A background poll makes temporal attribution deliberately ambiguous.
setInterval(() => {
  fetch("/api/health", { headers: { Accept: "application/json" } }).catch(() => {});
}, 4000);

bootstrapSession();
