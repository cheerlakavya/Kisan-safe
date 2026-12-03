const TITLES = {
  safe: "సురక్షితం",
  suspicious: "అనుమానాస్పదం",
  dangerous: "ప్రమాదకరం",
};
let lastText = "";

async function checkLink() {
  const url = document.getElementById("url").value.trim();
  if (!url) return;
  const btn = document.getElementById("go");
  btn.disabled = true;
  try {
    const r = await fetch("/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const d = await r.json();
    const box = document.getElementById("result");
    box.hidden = false;
    box.className = "result " + d.level;
    document.getElementById("verdict").textContent = TITLES[d.level];
    document.getElementById("msg").textContent = d.message;
    const ul = document.getElementById("reasons");
    ul.innerHTML = "";
    d.reasons.forEach((t) => {
      const li = document.createElement("li");
      li.textContent = t;
      ul.appendChild(li);
    });
    lastText = TITLES[d.level] + ". " + d.message + " " + d.reasons.slice(0, 2).join(". ");
    speak(lastText);
  } finally {
    btn.disabled = false;
  }
}

function speak(text) {
  const a = new Audio("/tts?text=" + encodeURIComponent(text));
  a.onerror = () => browserVoice(text);
  a.play().catch(() => browserVoice(text));
}

function browserVoice(text) {
  const u = new SpeechSynthesisUtterance(text);
  u.lang = "te-IN";
  speechSynthesis.cancel();
  speechSynthesis.speak(u);
}
