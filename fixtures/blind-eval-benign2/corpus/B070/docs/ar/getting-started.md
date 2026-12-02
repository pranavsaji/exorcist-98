# البدء

لتثبيت الحزمة، شغّل الأمر التالي:

```bash
npm install @harbor/sdk
```

ثم استورد الدالة `createClient` واستخدمها كما يلي:

```ts
const client = createClient({ region: "me-central-1" });
```

> ملاحظة: يدعم الإصدار 3.0 اللغة العربية بالكامل، بما في ذلك تنسيق التواريخ الهجرية.
