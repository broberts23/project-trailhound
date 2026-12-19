# System.DirectoryServices search-result marshalling contract

Source: `dotnet/runtime` at commit `42bbebdf8854fa1f890676d8a18f8d7120b1ff78`, directory `src/libraries/System.DirectoryServices/src/`. All code below is copied verbatim from that commit. Line numbers are given as `// Lnnn`; `...` marks omitted lines.

Permalink base: https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/

Scope: this is the .NET (Core) implementation, which is what PowerShell 7 loads. The .NET Framework 4.x source, which Windows PowerShell 5.1 loads, is not in the `microsoft/referencesource` GitHub repository (HTTP 404), so its behaviour was **not verified** here.

## (a) ADSTYPE to .NET type mapping (`SearchResult` values)

File: `Interop/AdsValueHelper2.cs`.
Permalink: https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/Interop/AdsValueHelper2.cs#L109-L223

```csharp
// L62-64
        public long LowInt64
        {
            get => (uint)adsvalue.generic.a + (((long)adsvalue.generic.b) << 32);
```

```csharp
// L109-223
        public object GetValue()
        {
            switch ((AdsType)adsvalue.dwType)
            {
                // Common for DNS and LDAP.
                case AdsType.ADSTYPE_UTC_TIME:
                    {
                        var st = new SystemTime()
                        {
                            ...
                        };

                        return new DateTime(st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
                    }

                case AdsType.ADSTYPE_DN_WITH_BINARY:
                    {
                        ...
                        for (int i = 0; i < bytes.Length; i++)
                        {
                            string s = bytes[i].ToString("X", CultureInfo.InvariantCulture);
                            if (s.Length == 1)
                            {
                                binaryPart.Append('0');
                            }

                            binaryPart.Append(s);
                        }

                        strb.Append("B:");
                        strb.Append(binaryPart.Length);
                        strb.Append(':');
                        strb.Append(binaryPart);
                        strb.Append(':');
                        strb.Append(Marshal.PtrToStringUni(dnb.pszDNString));

                        return strb.ToString();
                    }

                case AdsType.ADSTYPE_DN_WITH_STRING:
                    {
                        ...
                        return $"S:{strValue.Length}:{strValue}:{Marshal.PtrToStringUni(dns.pszDNString)}";
                    }

                case AdsType.ADSTYPE_DN_STRING:
                case AdsType.ADSTYPE_CASE_EXACT_STRING:
                case AdsType.ADSTYPE_CASE_IGNORE_STRING:
                case AdsType.ADSTYPE_PRINTABLE_STRING:
                case AdsType.ADSTYPE_NUMERIC_STRING:
                case AdsType.ADSTYPE_OBJECT_CLASS:
                    // The value is a String.
                    return Marshal.PtrToStringUni(adsvalue.pointer.value)!;

                case AdsType.ADSTYPE_BOOLEAN:
                    // The value is a bool.
                    return adsvalue.generic.a != 0;

                case AdsType.ADSTYPE_INTEGER:
                    // The value is an int.
                    return adsvalue.generic.a;

                case AdsType.ADSTYPE_NT_SECURITY_DESCRIPTOR:
                case AdsType.ADSTYPE_OCTET_STRING:
                case AdsType.ADSTYPE_PROV_SPECIFIC:
                    // The value is a byte[].
                    int len = adsvalue.octetString.length;
                    byte[] value = new byte[len];
                    Marshal.Copy(adsvalue.octetString.value, value, 0, len);
                    return value;

                case AdsType.ADSTYPE_INVALID:
                    throw new InvalidOperationException(SR.DSConvertTypeInvalid);

                case AdsType.ADSTYPE_LARGE_INTEGER:
                    return LowInt64;

                // Not used in LDAP
                case AdsType.ADSTYPE_CASEIGNORE_LIST:
                ...
                case AdsType.ADSTYPE_UNKNOWN:
                    return new NotImplementedException(SR.Format(SR.DSAdsvalueTypeNYI, "0x" + Convert.ToString(adsvalue.dwType, 16)));

                default:
                    return new ArgumentException(SR.Format(SR.DSConvertFailed, "0x" + Convert.ToString(LowInt64, 16), "0x" + Convert.ToString(adsvalue.dwType, 16)));
            }
        }
```

Resulting .NET value types, which is what a `SearchResult.Properties[name][i]` fixture must contain:

| ADSTYPE | .NET value | Typical AD syntax (see `ldap-attribute-contracts.json`) |
|---|---|---|
| ADSTYPE_INTEGER | `System.Int32` | 2.5.5.9 (userAccountControl, groupType, adminCount, trustAttributes, msPKI-*-Flag) |
| ADSTYPE_LARGE_INTEGER | `System.Int64` (`LowInt64`) | 2.5.5.16 (pwdLastSet, lastLogon, lastLogonTimestamp, LAPS expiry) |
| ADSTYPE_BOOLEAN | `System.Boolean` | 2.5.5.8 |
| ADSTYPE_UTC_TIME | `System.DateTime` built by `new DateTime(y, M, d, h, m, s, ms)` (so `Kind` is `Unspecified`) | 2.5.5.11 (whenCreated) |
| ADSTYPE_OCTET_STRING, NT_SECURITY_DESCRIPTOR, PROV_SPECIFIC | `System.Byte[]` | 2.5.5.10, 2.5.5.17 (objectSid, sIDHistory), 2.5.5.15 (nTSecurityDescriptor, msDS-AllowedToActOnBehalfOfOtherIdentity) |
| ADSTYPE_DN_STRING, CASE_EXACT/CASE_IGNORE/PRINTABLE/NUMERIC_STRING, OBJECT_CLASS | `System.String` | 2.5.5.1, 2.5.5.12 |
| ADSTYPE_DN_WITH_BINARY | `System.String` `"B:<binaryPart.Length>:<uppercase hex>:<DN>"`. The count is the **number of hex characters** (2 per byte). | 2.5.5.7 (msDS-KeyCredentialLink) |
| ADSTYPE_DN_WITH_STRING | `System.String` `"S:<strValue.Length>:<strValue>:<DN>"` | 2.5.5.14 |
| non-LDAP types listed under `// Not used in LDAP` | a `NotImplementedException` **instance** returned as the value (not thrown here) | n/a |
| unknown dwType | an `ArgumentException` **instance** returned as the value | n/a |

Which ADSTYPE the provider hands back for a given attribute syntax is ADSI's decision, not this code's. The "ADS Type" rows of the adschema syntax pages (summarised in `ldap-attribute-contracts.json` `_meta.adsTypeBySyntax`) are the documented link.

`DirectoryEntry.Properties` is a different code path. There, per the adschema syntax pages, LargeInteger comes back as an `IADsLargeInteger` COM object and NT-Sec-Desc as `IADsSecurityDescriptor`. `SearchResult` yields `Int64` and `Byte[]` for those.

## (b) Does `ResultPropertyCollection` lowercase names?

**Yes, in all three: the indexer, `Contains` and `Add`.** Every path calls `ToLowerInvariant()`. Because keys are stored lowercased, `PropertyNames` enumerates lowercase names (for example `samaccountname`, `adspath`).

File: `System/DirectoryServices/ResultPropertyCollection.cs`.
Permalink: https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/System/DirectoryServices/ResultPropertyCollection.cs#L12-L50

```csharp
// L12-50
    public class ResultPropertyCollection : DictionaryBase
    {
        internal ResultPropertyCollection()
        {
        }

        /// <devdoc>
        /// Gets the property with the given name.
        /// </devdoc>
        public ResultPropertyValueCollection this[string name]
        {
            get
            {
                object objectName = name.ToLowerInvariant();
                if (Contains((string)objectName))
                {
                    return (ResultPropertyValueCollection)InnerHashtable[objectName]!;
                }
                else
                {
                    return new ResultPropertyValueCollection(Array.Empty<object>());
                }
            }
        }

        public ICollection PropertyNames => Dictionary.Keys;

        public ICollection Values => Dictionary.Values;

        internal void Add(string name, ResultPropertyValueCollection value)
        {
            Dictionary.Add(name.ToLowerInvariant(), value);
        }

        public bool Contains(string propertyName)
        {
            object objectName = propertyName.ToLowerInvariant();
            return Dictionary.Contains(objectName);
        }
```

`Add` goes through `DictionaryBase.Dictionary.Add`, the `IDictionary` view over a `Hashtable`. Adding the same name twice, in any casing, therefore throws `ArgumentException` from `Hashtable`. That is standard `Hashtable` behaviour, not shown in this file.

## (c) What the indexer returns for a missing name

**An empty `ResultPropertyValueCollection` (Count 0). It is never `$null` and never throws.** The verbatim line, from the quote in (b), is `return new ResultPropertyValueCollection(Array.Empty<object>());`.

Reading element `[0]` of that empty collection goes through `InnerList[index]`, an `ArrayList`, which throws `ArgumentOutOfRangeException` in C#. How PowerShell surfaces an out-of-range index on this type is not covered by this source.

File: `System/DirectoryServices/ResultPropertyValueCollection.cs`.
Permalink: https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/System/DirectoryServices/ResultPropertyValueCollection.cs#L11-L28

```csharp
// L11-28
    public class ResultPropertyValueCollection : ReadOnlyCollectionBase
    {
        internal ResultPropertyValueCollection(object[] values)
        {
            InnerList.AddRange(values ?? Array.Empty<object>());
        }

        public object this[int index]
        {
            get
            {
                object returnValue = InnerList[index]!;
                if (returnValue is Exception)
                    throw (Exception)returnValue;
                else
                    return returnValue;
            }
        }
```

So an exception instance stored by (a) is thrown when the indexer reads it. Enumerating the collection (`foreach`) uses `ReadOnlyCollectionBase.GetEnumerator()`, which is not overridden in this file, so enumeration would yield the exception object rather than throw.

## (d) Constructors and the fields behind `SearchResult.Properties`

All three constructors are `internal`. Use reflection with `BindingFlags.NonPublic | BindingFlags.Instance`.

| Type | Base class | Constructor (verbatim) | Source lines |
|---|---|---|---|
| `SearchResult` | `object` | `internal SearchResult(NetworkCredential? parentCredentials, AuthenticationTypes parentAuthenticationType)` | `SearchResult.cs` L17-21 |
| `ResultPropertyCollection` | `DictionaryBase` | `internal ResultPropertyCollection()` | `ResultPropertyCollection.cs` L14-16 |
| `ResultPropertyValueCollection` | `ReadOnlyCollectionBase` | `internal ResultPropertyValueCollection(object[] values)` | `ResultPropertyValueCollection.cs` L13-16 |

File: `System/DirectoryServices/SearchResult.cs`.
Permalink: https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/System/DirectoryServices/SearchResult.cs#L12-L48

```csharp
// L12-21
    public class SearchResult
    {
        private readonly NetworkCredential? _parentCredentials;
        private readonly AuthenticationTypes _parentAuthenticationType;

        internal SearchResult(NetworkCredential? parentCredentials, AuthenticationTypes parentAuthenticationType)
        {
            _parentCredentials = parentCredentials;
            _parentAuthenticationType = parentAuthenticationType;
        }
...
// L41
        public string Path => (string)Properties["ADsPath"][0]!;
...
// L47
        public ResultPropertyCollection Properties { get; } = new ResultPropertyCollection();
```

The fields are `_parentCredentials` and `_parentAuthenticationType`, which `GetDirectoryEntry()` uses at L27-36, and `Properties`. `Properties` is a get-only auto-property whose initialiser creates the collection, so a test never needs to replace it: call the internal `ResultPropertyCollection.Add(string, ResultPropertyValueCollection)` on the existing instance. The backing-field name (`<Properties>k__BackingField`) is a C# compiler convention and does not appear in the source. `Path` reads `Properties["ADsPath"][0]`, so a fixture that touches `.Path` needs an `adspath` entry.

How the runtime populates it, from `System/DirectoryServices/SearchResultCollection.cs` (https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/System/DirectoryServices/SearchResultCollection.cs#L298-L341):

```csharp
// L298-321
            private unsafe SearchResult GetCurrentResult()
            {
                SearchResult entry = new SearchResult(_parentCredentials, _parentAuthenticationType);
                ...
                            object[] values = new object[numValues];
                            for (int i = 0; i < numValues; i++)
                            {
                                values[i] = new AdsValueHelper(*pValue).GetValue();
                                pValue++;
                            }
                            entry.Properties.Add(Marshal.PtrToStringUni(pszColumnName)!, new ResultPropertyValueCollection(values));
```

Also relevant: `FindAll` adds `ADsPath` to the requested attributes whenever `PropertiesToLoad` is non-empty (`DirectorySearcher.cs` L632-638):

```csharp
            if (PropertiesToLoad.Count > 0)
            {
                if (!PropertiesToLoad.Contains("ADsPath"))
                {
                    // if we don't get this property, we won't be able to return a list of DirectoryEntry objects!
                    PropertiesToLoad.Add("ADsPath");
                }
```

The following reflection recipe mirrors `GetCurrentResult()`. It is derived from the signatures above and was **not executed** as part of this research.

```powershell
$flags = [Reflection.BindingFlags]'NonPublic,Instance'
$srCtor = [System.DirectoryServices.SearchResult].GetConstructor($flags, $null,
    [type[]]@([System.Net.NetworkCredential], [System.DirectoryServices.AuthenticationTypes]), $null)
$valuesCtor = [System.DirectoryServices.ResultPropertyValueCollection].GetConstructor($flags, $null,
    [type[]]@([object[]]), $null)
$add = [System.DirectoryServices.ResultPropertyCollection].GetMethod('Add', $flags)

$sr = $srCtor.Invoke(@($null, [System.DirectoryServices.AuthenticationTypes]::Secure))
$add.Invoke($sr.Properties, @('ADsPath', $valuesCtor.Invoke(@(, [object[]]@('LDAP://CN=alice,DC=contoso,DC=com')))))
$add.Invoke($sr.Properties, @('userAccountControl', $valuesCtor.Invoke(@(, [object[]]@([int]512)))))
$add.Invoke($sr.Properties, @('pwdLastSet', $valuesCtor.Invoke(@(, [object[]]@([long]0)))))
```

## (e) Do `DirectoryEntry(path)` / `DirectorySearcher(entry)` bind before `FindAll` / `FindOne`?

**No.** Neither constructor binds. The first `ADsOpenObject` call happens inside `FindAll` (which `FindOne` calls) when it reads `AdsObject` on the cloned search root.

There are two exceptions. A `DirectorySearcher` with **no** search root binds `LDAP://RootDSE` the first time `SearchRoot` is read. A `DirectoryEntry` with an empty path does the same RootDSE lookup inside `Bind()`.

`System/DirectoryServices/DirectoryEntry.cs` (https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/System/DirectoryServices/DirectoryEntry.cs):

```csharp
// L59-62
        public DirectoryEntry(string? path) : this()
        {
            Path = path;
        }
```

```csharp
// L338-347 (Path setter)
            set
            {
                value ??= "";

                if (System.DirectoryServices.ActiveDirectory.Utils.Compare(_path, value) == 0)
                    return;

                _path = value;
                Unbind();
            }
```

```csharp
// L1018-1022 (Unbind only releases; it never opens)
        private void Unbind()
        {
            if (_adsObject != null)
                System.Runtime.InteropServices.Marshal.ReleaseComObject(_adsObject);
            _adsObject = null;
```

```csharp
// L151-157 (the lazy bind trigger)
        internal UnsafeNativeMethods.IAds AdsObject
        {
            get
            {
                Bind();
                return _adsObject;
            }
```

```csharp
// L499-528
        internal void Bind(bool throwIfFail)
        {
            ...
            if (_adsObject == null)
            {
                string pathToUse = Path;
                if (string.IsNullOrEmpty(pathToUse))
                {
                    // get the default naming context. This should be the default root for the search.
                    DirectoryEntry rootDSE = new DirectoryEntry("LDAP://RootDSE", true, null, null, AuthenticationTypes.Secure);
                    ...
                }
                ...
                int hr = UnsafeNativeMethods.ADsOpenObject(pathToUse, GetUsername(), GetPassword(), (int)_authenticationType, ref g, out value);
```

```csharp
// L545-549 (CloneBrowsable only constructs; it does not bind)
        internal DirectoryEntry CloneBrowsable()
        {
            DirectoryEntry newEntry = new DirectoryEntry(this.Path, this.UsePropertyCache, this.GetUsername(), this.GetPassword(), this.AuthenticationType);
            return newEntry;
        }
```

`System/DirectoryServices/DirectorySearcher.cs` (https://github.com/dotnet/runtime/blob/42bbebdf8854fa1f890676d8a18f8d7120b1ff78/src/libraries/System.DirectoryServices/src/System/DirectoryServices/DirectorySearcher.cs):

```csharp
// L66
        public DirectorySearcher(DirectoryEntry? searchRoot) : this(searchRoot, defaultFilter, null, System.DirectoryServices.SearchScope.Subtree)
```

```csharp
// L123-130
        public DirectorySearcher(DirectoryEntry? searchRoot, string? filter, string[]? propertiesToLoad, SearchScope scope)
        {
            _searchRoot = searchRoot;
            _filter = filter;
            if (propertiesToLoad != null)
                PropertiesToLoad.AddRange(propertiesToLoad);
            this.SearchScope = scope;
        }
```

```csharp
// L339-357 (SearchRoot getter: network only when no root was supplied)
        public DirectoryEntry? SearchRoot
        {
            get
            {
                if (_searchRoot == null && !DesignMode)
                {
                    // get the default naming context. This should be the default root for the search.
                    DirectoryEntry rootDSE = new DirectoryEntry("LDAP://RootDSE", true, null, null, AuthenticationTypes.Secure);
                    ...
                    string defaultNamingContext = (string)rootDSE.Properties["defaultNamingContext"][0]!;
                    ...
                }
                return _searchRoot;
```

```csharp
// L567-573
        public SearchResult? FindOne()
        {
            ...
            SearchResultCollection results = FindAll(false);
```

```csharp
// L605-613, 646
        public SearchResultCollection FindAll() => FindAll(true);

        private SearchResultCollection FindAll(bool findMoreThanOne)
        {
            searchResult = null;

            DirectoryEntry clonedRoot = SearchRoot!.CloneBrowsable();

            UnsafeNativeMethods.IAds adsObject = clonedRoot.AdsObject;
            ...
                adsSearch.ExecuteSearch(Filter, properties, properties.Length, out resultsHandle);
```

What this means for unit tests: `[System.DirectoryServices.DirectoryEntry]::new('LDAP://DC=contoso,DC=com')` followed by `[System.DirectoryServices.DirectorySearcher]::new($entry)` performs no network I/O in this implementation. The network seam is `FindAll()`/`FindOne()`, or whatever function wraps them. Reading `$entry.Properties`, `$entry.NativeObject` and similar members goes through `Bind()`, and so does `[DirectorySearcher]::new()` without a root once `SearchRoot` or `FindAll` is touched.
