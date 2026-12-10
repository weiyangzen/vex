// SPDX-License-Identifier: Apache-2.0
// Normalized W3C IndexedDB & [SecureContext] StorageManager / OPFS surface for VuroWebABI v1.
typedef (unrestricted double or DOMString or ArrayBuffer) IDBValidKey;
enum IDBTransactionMode { "readonly", "readwrite", "versionchange" };
enum IDBTransactionDurability { "default", "strict", "relaxed" };
enum IDBRequestReadyState { "pending", "done" };
enum FileSystemHandleKind { "file", "directory" };
dictionary IDBDatabaseInfo { DOMString name = ""; unsigned long long version = 0; };
dictionary IDBObjectStoreParameters { (DOMString or sequence<DOMString>)? keyPath = null; boolean autoIncrement = false; };
dictionary IDBTransactionOptions { IDBTransactionDurability durability = "default"; };
dictionary StorageEstimate { unsigned long long usage = 0; unsigned long long quota = 0; };
dictionary FileSystemGetFileOptions { boolean create = false; };
dictionary FileSystemGetDirectoryOptions { boolean create = false; };
dictionary FileSystemRemoveOptions { boolean recursive = false; };
dictionary FileSystemCreateWritableOptions { boolean keepExistingData = false; };
[Exposed=(Window,Worker)]
interface IDBRequest : EventTarget {
  readonly attribute any result;
  readonly attribute DOMString? errorName;
  readonly attribute IDBRequestReadyState readyState;
};
[Exposed=(Window,Worker)]
interface IDBOpenDBRequest : IDBRequest {
  attribute EventHandler? onupgradeneeded;
  attribute EventHandler? onblocked;
};
[Exposed=(Window,Worker)]
interface IDBFactory {
  IDBOpenDBRequest open(DOMString name, optional [EnforceRange] unsigned long long version);
  IDBOpenDBRequest deleteDatabase(DOMString name);
  Promise<sequence<IDBDatabaseInfo>> databases();
  short cmp(IDBValidKey first, IDBValidKey second);
};
[Exposed=(Window,Worker)]
interface IDBDatabase : EventTarget {
  readonly attribute DOMString name;
  readonly attribute unsigned long long version;
  readonly attribute FrozenArray<DOMString> objectStoreNames;
  IDBTransaction transaction((DOMString or sequence<DOMString>) storeNames, optional IDBTransactionMode mode = "readonly", optional IDBTransactionOptions options = {});
  undefined close();
  IDBObjectStore createObjectStore(DOMString name, optional IDBObjectStoreParameters options = {});
  undefined deleteObjectStore(DOMString name);
};
[Exposed=(Window,Worker)]
interface IDBTransaction : EventTarget {
  readonly attribute FrozenArray<DOMString> objectStoreNames;
  readonly attribute IDBTransactionMode mode;
  readonly attribute IDBTransactionDurability durability;
  readonly attribute IDBDatabase db;
  IDBObjectStore objectStore(DOMString name);
  undefined commit();
  undefined abort();
};
[Exposed=(Window,Worker)]
interface IDBObjectStore {
  attribute DOMString name;
  readonly attribute (DOMString or sequence<DOMString>)? keyPath;
  readonly attribute boolean autoIncrement;
  readonly attribute IDBTransaction transaction;
  IDBRequest put(any value, optional IDBValidKey key);
  IDBRequest add(any value, optional IDBValidKey key);
  IDBRequest delete(IDBValidKey query);
  IDBRequest clear();
  IDBRequest get(IDBValidKey query);
  IDBRequest getAll(optional IDBValidKey query, optional [EnforceRange] unsigned long count);
  IDBRequest count(optional IDBValidKey query);
};
[Exposed=(Window,Worker), SecureContext]
interface StorageManager {
  Promise<boolean> persisted();
  Promise<boolean> persist();
  Promise<StorageEstimate> estimate();
  Promise<FileSystemDirectoryHandle> getDirectory();
};
[Exposed=(Window,Worker), SecureContext]
interface FileSystemHandle {
  readonly attribute FileSystemHandleKind kind;
  readonly attribute USVString name;
  Promise<boolean> isSameEntry(FileSystemHandle other);
};
[Exposed=(Window,Worker), SecureContext]
interface FileSystemWritableFileStream : WritableStream {
  Promise<undefined> writeChunk((ArrayBuffer or Uint8Array or Blob or USVString) data);
  Promise<undefined> seek(unsigned long long position);
  Promise<undefined> truncate(unsigned long long size);
};
[Exposed=(Window,Worker), SecureContext]
interface FileSystemFileHandle : FileSystemHandle {
  Promise<Blob> getFile();
  Promise<FileSystemWritableFileStream> createWritable(optional FileSystemCreateWritableOptions options = {});
};
[Exposed=(Window,Worker), SecureContext]
interface FileSystemDirectoryHandle : FileSystemHandle {
  Promise<FileSystemFileHandle> getFileHandle(USVString name, optional FileSystemGetFileOptions options = {});
  Promise<FileSystemDirectoryHandle> getDirectoryHandle(USVString name, optional FileSystemGetDirectoryOptions options = {});
  Promise<undefined> removeEntry(USVString name, optional FileSystemRemoveOptions options = {});
  Promise<sequence<USVString>?> resolve(FileSystemHandle possibleDescendant);
  async iterable<USVString, FileSystemHandle>;
};
partial interface Window {
  [SameObject] readonly attribute IDBFactory indexedDB;
  [SecureContext, SameObject] readonly attribute StorageManager storage;
};
