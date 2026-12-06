# tlv-pull-parser
This project hosts a TLV parser, a TLV serializer, and utilities for working with TLV content from smart cards. 

 * Efficient TLV pull-parser (`parser`)
   * reusable instances
   * minimal/zero object creation
   * simple drill-down support 
     * code structure mirrors TLV data structure
 * Reusable BER-TLV serializer (`serializer`)
   * single growable buffer with nested tag support
   * zero runtime dependencies
 * Customizable TLV pretty-printer (`utilities`)
 
The project has zero dependencies, and runs on Java 8 and later, including Android.

# License
[European Union Public Licence v1.2](https://eupl.eu/).

# Usage
Get your APDU response, then create a parser:

```java
byte[] responseApdu = ...

LenientTlvPullParser pullParser = new LenientTlvPullParser(responseApdu, 0, responseApdu.length - 2);
```

and note that parser instances are reusable. 

Iterate over tags

```java
do {
  int tag = pullParser.nextTag();
  if(tag == -1) {
    break;
  }
  // your code here
} while(true);
```

The tag is its bytes as they are in the data, and as printed by the pretty-printer, so the tag `9F 81 01` is `0x9F8101`. 
Compare with -1, not with 0: a tag of 4 bytes whose first byte is `80` or more is a negative int, like `0xDF818203`. 
No tag is -1, as the last byte of a tag has b8 = 0 (no more bytes follow).

The parser returns -1 both at the end of the data and at malformed data, like a payload which is cut off, and then stops. 
Tell the two apart with

```java
if(pullParser.isMalformed()) {
  // the data is not complete, or not TLV
}
```

The parser does not automatically go into child containers (i.e. like a JSON pull parser would), drill down must be done manually.  

For targeting a structure like 

```
6F 56 -- Template, File Control Parameters and File Management Data (FCI)
      84 07 -- Dedicated File (DF) Name
            A0 00 00 00 04 10 10
      A5 4B -- File Control Information (FCI) Proprietary Template
            50 10 -- Application Label
                  Debit Mastercard
```

drill down the built-in payload parser chaining:

```java
LenientTlvPullParser rootTemplate = pullParser.parseTagLengthValuePayload(0x6F); // skip to tag + drill down
if(rootTemplate != null) {
  LenientTlvPullParser proprietaryTemplate = rootTemplate.parseTagLengthValuePayload(0xA5); // skip to tag + drill down
  if(proprietaryTemplate != null) {
     // process application label and so on
  }
}
```

where each call to `parseTagLengthValuePayload` returns a child `LenientTlvPullParser` which works on the same buffer, 
but with different offsets. Consuming all child parser contents before accessing the parent parser again is not necessary. 

`00` bytes before, between and after data objects are skipped as padding. ISO/IEC 7816-4 allows `FF` padding too, but EMV has 
tags which start with `FF` (like `FF60`), so by default `FF` is the first byte of a tag. For ISO/IEC 7816-4 data, skip `FF` too with

```java
pullParser.setPaddingFF(true);
```

which applies to the child parsers too. The pretty-printer has the same setting: `TlvPrettyPrinter.newBuilder().withPaddingFF(true)`.

The pretty-printer also prints data which the parsers do not return, as it is malformed, as far as it can be read, and marks 
where the parsers stop with `[malformed tag]` or `[malformed length]`. For example, it goes on after a tag of more than 4 bytes, 
and prints the content of a constructed data object of indefinite length up to its end-of-contents.

## Serializing TLV
Create a reusable `TlvSerializer` (module `serializer`) to serialize definite-form BER-TLV into a single growable
buffer, or `TagLengthSerializer` for tag-length lists (such as EMV PDOL/CDOL):

```java
TlvSerializer serializer = new TlvSerializer();
serializer.begin(0x6E)
    .begin(0x7A)
        .writeUnsignedInt(0x93, 0x24, 3)
    .end()
    .writeUnsignedByte(0x8A, 0x05)
.end();
byte[] encoded = serializer.toByteArray();
```

```java
TagLengthSerializer pdol = new TagLengthSerializer()
    .write(0x9F02, 6)
    .write(0x9F1A, 2);
serializer.reset();
serializer.write(0x9F38, pdol);
```

Note that `TagLengthSerializer` writes lengths in BER-TLV form. For EMV data object lists (EMV Book 3, 5.4), where
the length is always a single byte, this is only valid for lengths 0 to 127: a length of 128 or more is written in
long form (for example 128 as `81 80` rather than `80`), which an EMV reader takes as a different length followed by
the start of the next tag.

Both serializers support `setPaddingFF(true)` for ISO/IEC 7816-4 mode (rejects `FF`-prefixed tags and emits `FF` in
`writePadding(int)`), and `reset()` to reuse the backing buffer.

# Release
Release version is determined from the latest release tag. Add `[major|minor|patch]` to the commit message to control version increment. 
