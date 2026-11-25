const BASE = "/api";

async function lazyRequest(method, path) {
  const response = await fetch(BASE + path, {
    method,
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
}

const statsBox = document.getElementById("lazy-stats");
const reportBox = document.getElementById("report-box");
const failureBox = document.getElementById("failure-box");

setTimeout(async () => {
  try {
    const stats = await lazyRequest("GET", "/lazy/stats");
    if (statsBox) statsBox.textContent = `订单 ${stats.orders} · 用户 ${stats.users}`;
  } catch (error) {
    if (statsBox) statsBox.textContent = "统计加载失败";
  }
}, 350);

document.getElementById("load-report")?.addEventListener("click", async () => {
  try {
    const module = await import("/static/report-chunk.js");
    const summary = await module.render();
    if (reportBox) reportBox.textContent = `报告总数：${summary.total}`;
  } catch (error) {
    if (reportBox) reportBox.textContent = "报告加载失败";
  }
});

document.getElementById("fail-request")?.addEventListener("click", async () => {
  try {
    await lazyRequest("GET", "/error");
  } catch (error) {
    if (failureBox) failureBox.textContent = "已捕获预期失败";
  }
});

setInterval(() => {
  fetch("/api/health", { headers: { Accept: "application/json" } }).catch(() => {});
}, 4000);
