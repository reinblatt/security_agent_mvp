use crate::PkiError;

pub fn extract_spiffe_uri_from_cert_der(cert_der: &[u8]) -> Result<String, PkiError> {
    // Minimal X.509 parse: Certificate -> tbsCertificate -> extensions [3] -> SAN (2.5.29.17)
    let (cert_value, _) = der_read_value(cert_der).ok_or(PkiError::BadSan)?;
    let (tbs_tlv, _) = der_read_tlv(cert_value).ok_or(PkiError::BadSan)?;
    let (tbs_value, _) = der_read_value(tbs_tlv).ok_or(PkiError::BadSan)?;
    let mut rest = tbs_value;
    if rest.first().copied() == Some(0xa0) {
        let (_, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        rest = after;
    }
    // serial, signature, issuer, validity, subject, spki
    for _ in 0..6 {
        let (_, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        rest = after;
    }
    // issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    while !rest.is_empty() {
        let (tlv, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        let tag = tlv[0];
        if tag == 0xa3 {
            let ext_seq = der_read_explicit_value(tlv).ok_or(PkiError::BadSan)?;
            return find_san_uri(ext_seq);
        }
        rest = after;
    }
    Err(PkiError::BadSan)
}

fn find_san_uri(exts: &[u8]) -> Result<String, PkiError> {
    let mut rest = exts;
    while !rest.is_empty() {
        let (ext_tlv, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        let (ext_value, _) = der_read_value(ext_tlv).ok_or(PkiError::BadSan)?;
        let (oid_tlv, ext_rest) = der_read_tlv(ext_value).ok_or(PkiError::BadSan)?;
        let (oid, _) = der_read_value(oid_tlv).ok_or(PkiError::BadSan)?;
        // OID 2.5.29.17 = 55 1d 11
        if oid == [0x55, 0x1d, 0x11] {
            let (val_tlv, _) = der_read_tlv(ext_rest).ok_or(PkiError::BadSan)?;
            let (val, _) = der_read_value(val_tlv).ok_or(PkiError::BadSan)?;
            // value is OCTET STRING containing GeneralNames
            let (names_tlv, _) = der_read_tlv(val).ok_or(PkiError::BadSan)?;
            let (names, _) = der_read_value(names_tlv).ok_or(PkiError::BadSan)?;
            return find_uri_in_general_names(names);
        }
        rest = after;
    }
    Err(PkiError::BadSan)
}

fn find_uri_in_general_names(mut rest: &[u8]) -> Result<String, PkiError> {
    while !rest.is_empty() {
        let (tlv, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        if tlv[0] == 0x86 {
            // uniformResourceIdentifier [6] IA5String
            let (value, _) = der_read_value(tlv).ok_or(PkiError::BadSan)?;
            let uri = std::str::from_utf8(value).map_err(|_| PkiError::BadSan)?;
            if uri.starts_with("spiffe://") {
                return Ok(uri.to_string());
            }
        }
        rest = after;
    }
    Err(PkiError::BadSan)
}

/// Extract the SubjectPublicKeyInfo TLV (tag+length+value) from a DER cert.
/// Used to confirm a CA private key actually belongs to the CA certificate.
pub fn spki_tlv_from_cert_der(cert_der: &[u8]) -> Result<Vec<u8>, PkiError> {
    let (cert_value, _) = der_read_value(cert_der).ok_or(PkiError::BadSan)?;
    let (tbs_tlv, _) = der_read_tlv(cert_value).ok_or(PkiError::BadSan)?;
    let (tbs_value, _) = der_read_value(tbs_tlv).ok_or(PkiError::BadSan)?;
    let mut rest = tbs_value;
    if rest.first().copied() == Some(0xa0) {
        let (_, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        rest = after;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, after) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
        rest = after;
    }
    let (spki_tlv, _) = der_read_tlv(rest).ok_or(PkiError::BadSan)?;
    Ok(spki_tlv.to_vec())
}

fn der_read_explicit_value(tlv: &[u8]) -> Option<&[u8]> {
    let (value, _) = der_read_value(tlv)?;
    let (inner, _) = der_read_value(value)?;
    Some(inner)
}

fn der_read_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &input[2..2 + n] {
            len = (len << 8) | (*b as usize);
        }
        (len, 2 + n)
    };
    let total = header_len.checked_add(len)?;
    if input.len() < total {
        return None;
    }
    Some((&input[..total], &input[total..]))
}

fn der_read_value(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tlv, rest) = der_read_tlv(input)?;
    let len_byte = tlv[1];
    let header_len = if len_byte < 0x80 {
        2usize
    } else {
        2 + (len_byte & 0x7f) as usize
    };
    Some((&tlv[header_len..], rest))
}
