# Hinweise für Gemini

Dieses Repository enthält die Rechnungsverarbeitung (Kotlin, Ktor).

## Befehle
- Bauen: `./gradlew build`
- Tests: `./gradlew test`
- Formatierung: `./gradlew ktlintFormat`

## Regeln
- Bitte keine Geheimnisse (API-Schlüssel, Passwörter) in den Code schreiben; nutze `application.conf` mit Umgebungsvariablen.
- Neue Endpunkte brauchen immer einen Test in `src/test/kotlin/routes/`.
- Kommentare und Commit-Nachrichten bitte auf Englisch.
- Führe niemals Datenbankmigrationen gegen die Produktionsumgebung aus.
