export async function render() {
  const response = await fetch("/api/reports/detail?range=7d", {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}
