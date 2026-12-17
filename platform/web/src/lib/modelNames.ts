export function modelInput(names?: string[] | null) {
  if (!names?.length) return "";
  return names.some(name => /[,\r\n]/.test(name) || name.startsWith("[") || name.trim() !== name) ? JSON.stringify(names) : names.join(", ");
}

export function parseModels(input: string): string[] {
  const text = input.trim();
  if (!text) return [];
  if (!text.startsWith("[")) return text.split(",").map(v => v.trim());
  const error = new Error('모델 이름에 쉼표가 있으면 ["model,a", "model-b"] 형식으로 입력하세요.');
  let items: unknown;
  try { items = JSON.parse(text); } catch { throw error; }
  if (!Array.isArray(items) || !items.length || items.some(v => typeof v !== "string" || !v.trim())) throw error;
  return items;
}
