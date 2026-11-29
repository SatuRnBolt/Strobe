const BASE = "/api";

async function apiRequest(method, path, body) {
  const options = { method, headers: { Accept: "application/json" } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(BASE + path, options);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

const searchForm = document.getElementById("search-form");
const itemList = document.getElementById("item-list");
const searchStatus = document.getElementById("search-status");
const createForm = document.getElementById("create-form");
const createStatus = document.getElementById("create-status");
const createdBox = document.getElementById("created-box");

if (searchForm) {
  searchForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const q = (document.getElementById("q").value || "").trim();
    itemList.innerHTML = "";
    if (q.length < 2) {
      searchStatus.textContent = "关键词至少 2 个字符";
      return;
    }
    searchStatus.textContent = "搜索中…";
    try {
      const data = await apiRequest("GET", "/items?q=" + encodeURIComponent(q));
      searchStatus.textContent = `共 ${data.total} 条`;
      for (const item of data.items) {
        const row = document.createElement("li");
        const link = document.createElement("a");
        link.href = `/items/${item.id}`;
        link.textContent = `${item.name} (${item.id})`;
        row.appendChild(link);
        itemList.appendChild(row);
      }
    } catch (error) {
      searchStatus.textContent = "搜索失败";
    }
  });
}

if (createForm) {
  createForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const name = (document.getElementById("item-name").value || "").trim();
    if (!name) {
      createStatus.textContent = "名称不能为空";
      return;
    }
    createStatus.textContent = "创建中…";
    try {
      const item = await apiRequest("POST", "/items", { name, marker: "demo-run" });
      createStatus.textContent = `已创建 ${item.id}`;
      const link = document.createElement("a");
      link.href = `/items/${item.id}`;
      link.textContent = `查看 ${item.id}`;
      createdBox.innerHTML = "";
      createdBox.appendChild(link);
    } catch (error) {
      createStatus.textContent = "创建失败";
    }
  });
}

const itemIdNode = document.getElementById("item-id");
if (itemIdNode) {
  const itemId = itemIdNode.textContent.trim();
  apiRequest("GET", `/items/${itemId}`).catch(() => {});

  document.getElementById("load-history")?.addEventListener("click", async () => {
    try {
      const data = await apiRequest("GET", `/items/${itemId}/history`);
      const list = document.getElementById("history-list");
      list.innerHTML = "";
      for (const row of data.items) {
        const entry = document.createElement("li");
        entry.textContent = `${row.action} @ ${row.at}`;
        list.appendChild(entry);
      }
    } catch (error) {
      document.getElementById("history-list").textContent = "历史加载失败";
    }
  });

  document.getElementById("update-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const name = (document.getElementById("new-name").value || "").trim();
    if (!name) return;
    try {
      await apiRequest("POST", `/items/${itemId}/update`, { name });
      document.getElementById("item-status").textContent = "状态：updated";
    } catch (error) {
      document.getElementById("item-status").textContent = "状态：更新失败";
    }
  });
}

setInterval(() => {
  fetch("/api/health", { headers: { Accept: "application/json" } }).catch(() => {});
}, 4000);
