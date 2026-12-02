import { slugify } from "./slug";

test("strips zero-width characters pasted from Google Docs", () => {
  expect(slugify("Hello​World")).toBe("helloworld");
  expect(slugify("﻿Release notes")).toBe("release-notes");
  expect(slugify("co­operate")).toBe("cooperate");
});

test("removes accents", () => {
  expect(slugify("Crème brûlée")).toBe("creme-brulee");
});
