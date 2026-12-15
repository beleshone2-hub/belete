BELETE ANTIVIRUS 3.8 - ለ WINDOWS INSTALLER መስሪያ
=================================================

በዚህ folder ውስጥ:
  belete_antivirus.py   - ፕሮግራሙ
  belete.ico/.png       - የ app ምልክት (icon)
  build_windows.bat     - .exe እና Setup.exe ን ይሰራል
  installer.iss         - የ installer ቅንብር (Inno Setup)
  belete_keygen.py      - license key መስሪያ (የእርስዎ ብቻ! ለደንበኛ አይሰጥም)

አንድ ጊዜ ብቻ የሚደረግ:
  1. Python ን ከ python.org ይጫኑ ("Add python.exe to PATH" ምልክት ያድርጉ)
  2. Inno Setup 6 ን ከ https://jrsoftware.org/isdl.php ይጫኑ (ነፃ)
  3. belete_private.key ካለዎት ወደዚህ folder ይቅዱት። ከሌለዎት:
        python belete_keygen.py init
  4. License ቁልፉን ወደ ፕሮግራሙ ያስገቡ:
        python belete_keygen.py patch belete_antivirus.py
     የሰርቨርዎን አድራሻ ያስገቡ (ሰርቨሩ ከተዘጋጀ በኋላ):
        python belete_keygen.py setserver https://YOUR-SERVER belete_antivirus.py

Installer መስራት:
  5. build_windows.bat ላይ ሁለት ጊዜ ይጫኑ
  6. ውጤቱ: Output\BeleteAntivirus-Setup-3.8.exe  <- ይህን ነው ለደንበኞች የሚሰጡት

ደንበኛው Setup ን ሲጭን:
  - Start menu ውስጥ "Belete Antivirus" ይገባል (በ app ምልክቱ)
  - Desktop ላይ ምልክት ይፈጠራል (ከመረጠ)
  - ኮምፒውተሩ ሲከፈት ራሱ ይነሳል፣ ከሰዓቱ አጠገብ 🛡 ምልክት ሆኖ ይቀመጣል
  - Settings > Apps ውስጥ ይታያል፤ እንደማንኛውም app Uninstall ማድረግ ይቻላል

⚠ belete_private.key ን እና licenses.csv ን ለማንም አይስጡ፣ በ installer ውስጥም አያስገቡ።
