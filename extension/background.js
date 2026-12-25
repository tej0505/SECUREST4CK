const API = 'http://127.0.0.1:5000';

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'secure-st4ck-image',
    title: 'Analyze image',
    contexts: ['image']
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== 'secure-st4ck-image' || !info.srcUrl) return;

  try {
    const r = await fetch(API + '/api/image-url', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({url: info.srcUrl})
    });
    const result = await r.json();
    if (!r.ok) throw new Error(result.error || 'Image analysis failed');

    await chrome.storage.local.set({
      pendingImageAnalysis: {
        result,
        preview: info.srcUrl,
        source: info.pageUrl || info.srcUrl,
        createdAt: Date.now()
      }
    });

    await chrome.action.openPopup();
  } catch (error) {
    await chrome.storage.local.set({
      pendingImageAnalysisError: String(error.message || error)
    });
    try { await chrome.action.openPopup(); } catch {}
  }
});
