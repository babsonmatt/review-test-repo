import { test, expect } from "bun:test";
import { deepClone, parseDuration, truncate, groupBy, LRUCache } from "../src/utils";

test("deepClone handles primitives", () => {
  expect(deepClone(42)).toBe(42);
  expect(deepClone("hello")).toBe("hello");
  expect(deepClone(null)).toBe(null);
  expect(deepClone(undefined)).toBe(undefined);
});

test("deepClone handles objects", () => {
  const obj = { a: 1, b: { c: 2 } };
  const clone = deepClone(obj);
  expect(clone).toEqual(obj);
  clone.b.c = 99;
  expect(obj.b.c).toBe(2); // original unchanged
});

test("deepClone handles arrays", () => {
  const arr = [1, [2, 3], { a: 4 }];
  const clone = deepClone(arr);
  expect(clone).toEqual(arr);
  (clone[2] as any).a = 99;
  expect((arr[2] as any).a).toBe(4);
});

test("deepClone handles Date", () => {
  const date = new Date("2024-01-01");
  const clone = deepClone(date);
  expect(clone.getTime()).toBe(date.getTime());
  expect(clone).not.toBe(date);
});

test("deepClone handles Map", () => {
  const map = new Map([["a", 1], ["b", 2]]);
  const clone = deepClone(map);
  expect(clone.get("a")).toBe(1);
  clone.set("a", 99);
  expect(map.get("a")).toBe(1);
});

test("parseDuration parses various units", () => {
  expect(parseDuration("100ms")).toBe(100);
  expect(parseDuration("5s")).toBe(5000);
  expect(parseDuration("2m")).toBe(120000);
  expect(parseDuration("1h")).toBe(3600000);
  expect(parseDuration("1d")).toBe(86400000);
  expect(parseDuration("1w")).toBe(604800000);
});

test("parseDuration throws on invalid input", () => {
  expect(() => parseDuration("abc")).toThrow("Invalid duration");
  expect(() => parseDuration("5x")).toThrow("Invalid duration");
});

test("truncate works correctly", () => {
  expect(truncate("hello", 10)).toBe("hello");
  expect(truncate("hello world", 8)).toBe("hello...");
  expect(truncate("hi", 2)).toBe("hi");
});

test("groupBy groups items", () => {
  const items = [
    { name: "a", type: "x" },
    { name: "b", type: "y" },
    { name: "c", type: "x" },
  ];
  const groups = groupBy(items, (i) => i.type);
  expect(groups.x.length).toBe(2);
  expect(groups.y.length).toBe(1);
});

test("LRUCache basic operations", () => {
  const cache = new LRUCache<string, number>(3);
  cache.set("a", 1);
  cache.set("b", 2);
  cache.set("c", 3);
  expect(cache.get("a")).toBe(1);
  expect(cache.size).toBe(3);

  // Adding 4th should evict oldest unused
  cache.set("d", 4);
  expect(cache.size).toBe(3);
  // "b" should be evicted (a was accessed, so b is oldest)
  expect(cache.get("b")).toBeUndefined();
  expect(cache.get("c")).toBe(3);
  expect(cache.get("d")).toBe(4);
});
