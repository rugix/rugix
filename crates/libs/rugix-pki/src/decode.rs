//! Resource limits for decoding untrusted CMS update metadata.

use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use const_oid::db::rfc5911::ID_SIGNED_DATA;
use der::Decode;
use der::Header;
use der::Length;
use der::Reader;
use der::SliceReader;
use der::Tag;
use der::Tagged;

use crate::PkiError;
use crate::PkiResult;

/// Bound the size of what der 0.7 decodes, excluding encapsulated content, whose
/// octets require no SET OF sorting. Post-quantum signatures with a certificate chain
/// need tens of KiB, for example, about 36 KB for ML-DSA-87 with three intermediates.
const MAX_CMS_METADATA_SIZE: usize = 64 * 1024;
/// Bound the elements of each SET OF before der 0.7 sorts them, which takes quadratic
/// time in their number. This keeps decoding linear in the size of the metadata.
/// Legitimate signatures have at most a few elements per collection.
const MAX_COLLECTION_ELEMENTS: usize = 256;
const MAX_SIGNERS: usize = 16;

/// Decode CMS update metadata with bounded parsing and signer verification work.
pub(crate) fn decode_cms(cms_der: &[u8]) -> PkiResult<SignedData> {
    let content_info = ContentInfo::from_der(cms_der)
        .map_err(|error| PkiError::InvalidCms(format!("failed to parse ContentInfo: {error}")))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(PkiError::InvalidCms(format!(
            "unexpected content type: {}, expected SignedData",
            content_info.content_type
        )));
    }
    // Decode only framing and opaque fields before bounding metadata. This avoids
    // SET OF sorting while preserving support for large encapsulated content.
    let raw = content_info
        .content
        .decode_as::<RawSignedData>()
        .map_err(|error| {
            PkiError::InvalidCms(format!("failed to parse SignedData framing: {error}"))
        })?;
    let content_len = raw
        .encap_content_info
        .econtent
        .as_ref()
        .filter(|content| content.tag() == der::Tag::OctetString)
        .map_or(0, |content| content.value().len());
    if cms_der.len().saturating_sub(content_len) > MAX_CMS_METADATA_SIZE {
        return Err(PkiError::InvalidCms(format!(
            "CMS metadata exceeds the {} byte size limit",
            MAX_CMS_METADATA_SIZE
        )));
    }
    check_collection_sizes(cms_der)?;
    let signed_data: SignedData = content_info
        .content
        .decode_as()
        .map_err(|error| PkiError::InvalidCms(format!("failed to parse SignedData: {error}")))?;
    if signed_data.signer_infos.0.len() > MAX_SIGNERS {
        return Err(PkiError::InvalidCms(format!(
            "CMS exceeds the {} signer limit",
            MAX_SIGNERS
        )));
    }
    Ok(signed_data)
}

/// Check that no SET OF has more than [`MAX_COLLECTION_ELEMENTS`] elements.
///
/// CMS encodes some SET OF values with context-specific tags, such as the certificates
/// of signed data, so this bounds the elements of all context-specific constructed
/// values as well. Takes time linear in the size of `der`.
fn check_collection_sizes(der: &[u8]) -> PkiResult<()> {
    let invalid = |error: der::Error| PkiError::InvalidCms(format!("invalid DER: {error}"));
    let mut reader = SliceReader::new(der).map_err(invalid)?;
    // End, number of elements so far, and whether the number is bounded for each
    // enclosing constructed value.
    let mut enclosing: Vec<(Length, usize, bool)> = Vec::new();
    while !reader.is_finished() {
        let position = reader.position();
        while enclosing.last().is_some_and(|(end, ..)| *end <= position) {
            enclosing.pop();
        }
        if let Some((_, elements, bounded)) = enclosing.last_mut() {
            *elements += 1;
            if *bounded && *elements > MAX_COLLECTION_ELEMENTS {
                return Err(PkiError::InvalidCms(format!(
                    "CMS collection exceeds the {MAX_COLLECTION_ELEMENTS} element limit"
                )));
            }
        }
        let header = Header::decode(&mut reader).map_err(invalid)?;
        if header.tag.is_constructed() {
            let end = (reader.position() + header.length).map_err(invalid)?;
            let bounded = header.tag == Tag::Set || header.tag.is_context_specific();
            enclosing.push((end, 0, bounded));
        } else {
            reader.read_slice(header.length).map_err(invalid)?;
        }
    }
    Ok(())
}

/// Opaque collections defer all SET OF decoding until the metadata budget is checked.
#[derive(der::Sequence)]
struct RawSignedData<'a> {
    version: u8,
    digest_algorithms: der::asn1::AnyRef<'a>,
    encap_content_info: RawEncapsulatedContent<'a>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    certificates: Option<der::asn1::AnyRef<'a>>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    crls: Option<der::asn1::AnyRef<'a>>,
    signer_infos: der::asn1::AnyRef<'a>,
}

/// Borrow the content rather than copying potentially large primitive octets.
#[derive(der::Sequence)]
struct RawEncapsulatedContent<'a> {
    content_type: const_oid::ObjectIdentifier,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    econtent: Option<der::asn1::AnyRef<'a>>,
}
