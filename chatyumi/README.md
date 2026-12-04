# Chatyumi

A friendly AI chatbot that runs an open-source model (Qwen2.5 / Llama 3.2, GGUF) **inside the browser** with
[wllama](https://github.com/ngxson/wllama). No API key needed.

- English / Filipino interface, picked on first visit
- Typo detection (English + Tagalog word lists) that also tells Yumi what you probably meant
- Auto response mode: quick replies for short chat, careful "direct answer, then Because…" reasoning for hard questions (also reacts to how fast you type), plus an Auto brain that fits your device
- Skills, settings, new chat, rename and delete chat
- Accounts and cross-device chat sync (SQLite database)

## Run

Needs Node 22.13 or newer. No packages to install.

```
node server.js
```

Open http://localhost:3000. Accounts and chats are stored in `data/chatyumi.db`
(set `DATA_DIR` to change the folder, `PORT` to change the port).

The model (about 400 MB for the default) downloads from Hugging Face in the browser on the first message, then is cached.
