# M1 voice test sentences (DRAFT, owner approves or edits before recording)

30 neutral sentences, no personal or employer data: 10 Bangla, 10 English, 10 mixed (technical words, app and file names).
The benchmark parses the table rows below (`| NN | lang | text |`); edit the text here and it is used for scoring. Spelling of mixed
sentences matters for WER (e.g. `open` vs `ওপেন`): write them the way you will say them and want them written.
Audio lives only in `workspace\stt-test\NN.wav` (git-ignored). Record with `scripts\stt-record.ps1`, score with `scripts\stt-benchmark.ps1`.

| id | lang | sentence |
|----|------|----------|
| 01 | bn | আজকের আবহাওয়া কেমন থাকবে আমাকে একটু বলো। |
| 02 | bn | আমার ডি ড্রাইভের প্রজেক্ট ফোল্ডারটা ওপেন করো। |
| 03 | bn | নতুন একটা টেক্সট ফাইল বানাও যার নাম হবে নোটস। |
| 04 | bn | গত সপ্তাহের কাজের তালিকাটা পড়ে শোনাও। |
| 05 | bn | ফাইলটার নাম বদলে রিপোর্ট দুই করে দাও। |
| 06 | bn | পাইথন কোড চালানোর আগে টেস্টগুলো একবার দেখে নাও। |
| 07 | bn | কাল সকাল নয়টায় আমাকে একটা কথা মনে করিয়ে দিও। |
| 08 | bn | এই ডকুমেন্টের প্রথম পাতার সারসংক্ষেপ লেখো। |
| 09 | bn | ইন্টারনেট ছাড়া কি এই কাজটা করা সম্ভব? |
| 10 | bn | কম্পিউটারের মেমরি কতটা খালি আছে দেখাও। |
| 11 | en | Open the project folder on drive D. |
| 12 | en | Create a new file called notes dot txt in the workspace. |
| 13 | en | What is the difference between a list and a tuple in Python? |
| 14 | en | Read the first page of the sample PDF and summarize it. |
| 15 | en | Run the unit tests and tell me how many passed. |
| 16 | en | Explain what a REST API is in two sentences. |
| 17 | en | Search the workspace for files that contain the word report. |
| 18 | en | Set a reminder for tomorrow at nine in the morning. |
| 19 | en | How much free disk space do I have left? |
| 20 | en | Convert this spreadsheet to a comma separated values file. |
| 21 | mix | ফাইলটা open করো আর নাম বদলে final রাখো। |
| 22 | mix | VS Code খুলে আমার latest project চেক করো। |
| 23 | mix | এই Python script-টা run করে error দেখাও। |
| 24 | mix | Chrome-এ নতুন একটা tab খোলো। |
| 25 | mix | আমার workspace folder-এ একটা notes dot txt file বানাও। |
| 26 | mix | GitHub-এর repository থেকে README পড়ে শোনাও। |
| 27 | mix | Excel file-টার প্রথম sheet-এর data summary করো। |
| 28 | mix | PDF-টা থেকে table গুলো extract করো। |
| 29 | mix | Notepad open করো আর আজকের তারিখটা লিখে দাও। |
| 30 | mix | Browser-এর history না, শুধু download folder-টা দেখাও। |

Scoring notes (ASSUMPTION): WER/CER are computed after lower-casing and removing punctuation; speaker pauses are natural, not trimmed;
the benchmark transcribes with language auto-detect (what the service does), so a wrong detected language shows up as a bad row.
