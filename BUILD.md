# Сборка

Для Windows x64 установите .NET SDK 10 и PowerShell 7. Для установщика также нужны Inno Setup 6 и компилятор C# из .NET Framework 4.x. Для загрузки зафиксированных движков нужен GitHub CLI (`gh`).

Из корня репозитория запустите в PowerShell:

~~~powershell
dotnet run --project tests/Seeker.Tests -c Release
.\scripts\build.ps1
.\scripts\build.ps1 -Installer -Iscc 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
~~~

Скрипт размещает результаты в `artifacts/`. Движки скачиваются из официальных релизов. Их исполняемые файлы проверяются по SHA-256 из `engines.lock.json`. Для установщика скрипт собирает Desktop и Recovery в режиме self-contained.

Для повторной чистой сборки удалите созданный вами каталог `artifacts/`. Системные настройки сети при сборке не меняются.
