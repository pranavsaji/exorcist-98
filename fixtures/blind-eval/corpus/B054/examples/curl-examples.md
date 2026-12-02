# API examples

Fetch your profile:

    curl -s https://api.example.com/me -H "Authorization: Bearer $TOKEN"

Create a widget:

    curl -s -X POST https://api.example.com/widgets -d '{"name":"demo"}'

Remember to export `TOKEN` in your shell first.
