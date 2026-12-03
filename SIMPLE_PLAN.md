# AutoSecOps — Simple Bhasha Me Pura Plan

---

### 1. Asli Idea Kya Hai? (1 Line Me)
Normal security scanners sirf bol dete hain *"yahan bug ho sakta hai"*, aur normal chatbots sirf code suggest kar dete hain bina check kiye ki code chalta bhi hai ya nahi.  
**AutoSecOps** ek aisa system hai jo:
1. **Khud attack karke prove karta hai** ki bug sach me hai (**Red Agent**),
2. **Khud uska chhota sa fix likhta hai** (**Blue Agent**),
3. **Ek alag duplicate copy me test aur re-attack karke verify karta hai** ki fix se purana feature toota toh nahi aur attack ab ruk gaya ya nahi (**Orchestrator**),
4. **Aur last me tumhe (human ko) exact proof + diff dikhakar poochta hai** — *"Bhai, ye sab proof hai, ab batao merge karein ya reject?"*

---

### 2. Isme 4 Main Hisse Hain (Kaun Kya Karega?)

#### 1. Target App (`benchmark_app`) — Jisko Theek Karna Hai
Humne ek chhoti si local FastAPI app banayi hai jisme jaan-boojhkar **3 famous bugs** rakhe hain:
- **SQL Injection (CWE-89):** `/users/search?username=...` — yahan agar koi `' OR '1'='1` bhej de toh saare users (admin tak) dikh jate hain.
- **Command Injection (CWE-78):** `/tools/echo-host?host=...` — yahan agar koi `localhost; echo HACKED` bhej de toh server extra command bhi chala deta hai.
- **Path Traversal (CWE-22):** `/files/read?name=...` — yahan agar koi `../secret_canary.txt` bhej de toh wo folder se bahar ki secret file padh leta hai.

#### 2. Red Agent (Harshit ka module) — "Hacker / Tester"
- Ye app ka code aur allowed endpoints dekhta hai.
- Sochta hai ki kis endpoint par kaunsa test payload bhejna chahiye.
- Local app par wo payload chalata hai aur **actual result record karta hai** (e.g., *"Maine `' OR '1'='1` bheja, aur response me `admin` ka data aa gaya — matlab bug 100% real hai"*).

#### 3. Blue Agent (Sanskar ka module) — "Developer / Fixer"
- Ye Red Agent ka proof aur vulnerable code padhta hai.
- Samajhta hai ki galti kahan hai (e.g., SQL query me f-string use hui hai, parameterized `?` query honi chahiye).
- Kam se kam lines badalkar ek **fix (patch)** aur uska **diff** (kya hata, kya juda) banata hai.
- Agar test fail ho jaye, toh Orchestrator isko error wapas bhejta hai aur bolta hai *"Ye galti hui, dubara try karo"* (maximum 3 baar).

#### 4. Orchestrator + Guardrails (Shivansh ka module) — "Strict Manager"
AI agents par blind trust nahi karna hai — isliye Orchestrator **pure Python code** hai (rules follow karta hai, AI ki tarah guess nahi karta).

- **Guardrails (Security Rules):**
  - Agents kisi bhi internet URL ko scan nahi kar sakte — sirf humare 3 local endpoints allowed hain.
  - Agents test files ya Orchestrator ka code edit nahi kar sakte — sirf `benchmark_app/main.py` aur `db.py` edit kar sakte hain.
  - Agar Blue Agent syntax error wala code de de ya bahut zyada lines badal de, toh Orchestrator wahi rok deta hai.
- **Disposable Workspace (Alag Duplicate Folder):**
  - Fix ko kabhi bhi seedha main code par apply nahi karte.
  - Orchestrator pehle code ki ek temporary copy banata hai, usme fix lagata hai, phir 2 cheezein check karta hai:
    1. **`pytest` (Functional Test):** Kya normal users (`alice` ko search karna, `welcome.txt` padhna) abhi bhi sahi chal raha hai?
    2. **Re-attack:** Kya Red Agent ka wahi attack payload ab fail ho raha hai?
- **Final Decision (`PASS` / `FAIL` / `INCONCLUSIVE`):**
  - Dono pass hue toh **`PASS`**, 3 tries me bhi nahi hua toh **`FAIL`**, aur agar Red Agent bug reproduce hi nahi kar paya toh **`INCONCLUSIVE`**.

---

### 3. Ek Poori Run Kaise Chalegi? (Example: SQL Injection)

1. **Tum (Human) start karte ho:** Command chalayi — *"CWE-89 check karo"* (**Touchpoint #1**).
2. **Orchestrator:** Check karta hai ki app abhi normal tests pass kar rahi hai ya nahi.
3. **Red Agent:** `/users/search` par `' OR '1'='1` bhejta hai → `admin` record leak hota hai → **Bug Confirmed!**
4. **Blue Agent:** `f"SELECT ... '{username}'"` ko badalkar `conn.execute("SELECT ... WHERE username = ?", (username,))` karta hai.
5. **Orchestrator (Duplicate Copy me):**
   - Fix lagata hai → `pytest` chalata hai (`alice` search = PASS) → wahi `' OR '1'='1` dubara bhejta hai (ab 0 rows aati hain = Attack Blocked!).
6. **Decision:** `PASS`!
7. **Tumhare paas Review aata hai (Touchpoint #2):** Screen par dikhega:
   - Kya bug mila aur kya proof tha,
   - Exact code diff (green/red lines),
   - `pytest` aur re-attack ka result.
   - Tum **Approve** bologe toh original file backup hokar update ho jayegi (aur **Rollback** button/command bhi rahega); **Reject** bologe toh original code bilkul untouched rahega.

---

### 4. Phased Plan (Abhi Tak Kya Hua aur Aage Kya Karna Hai?)

- **Phase A (Complete ho chuka hai):**
  - Vulnerable FastAPI app (`CWE-89`, `CWE-78`, `CWE-22`), normal `pytest` tests, Pydantic data formats (taaki agents structured data me baat karein), Guardrails (rules), aur Disposable Workspace (duplicate copy + backup/rollback) ban gaya hai aur 11/11 tests pass hain.

- **Phase B (Agla Step — Agents banana):**
  - **LLM Adapter:** Ek common bridge banayenge jisse **Gemini API** bhi chal sake aur bina API key ke **Mock Mode** (testing ke liye) bhi chal sake.
  - **AST Inspector & PoC Runner:** Chhote tools jo code se sirf zaroori functions nikaalein aur local app par safe attack chalayein.
  - **Red Agent & Blue Agent:** Dono agents ko likhenge aur pehle ek bug (**CWE-89**) par test karenge.

- **Phase C (Loop, Retry & Review System):**
  - Orchestrator me poora state machine lagayenge (`Investigate → Patch → Verify → Retry → Decide`).
  - CLI banayenge jahan tum diff dekhkar Approve/Reject kar sako aur agar chaho toh Rollback kar sako.
  - Edge-case tests likhenge (jaise: 1st attempt fail ho aur 2nd me pass ho, ya out-of-scope file edit block ho).

- **Phase D (Teeno Bugs par Evaluation & Demo Ready):**
  - Teeno bugs (`CWE-89`, `CWE-78`, `CWE-22`) par run karke numbers nikaalenge (kitne reproduce hue, kitne fix hue, kitne retries lage, kitna time laga) — jo tumhare **project report & viva/demo** me kaam aayega.
  - Agar time raha toh ek clean **Streamlit UI** bhi bana denge review karne ke liye.
