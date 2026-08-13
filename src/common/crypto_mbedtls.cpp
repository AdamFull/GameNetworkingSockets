//========= Copyright Valve LLC, All rights reserved. ========================
//
// mbedTLS crypto backend, added for nx2d. GNS ships OpenSSL, libsodium and
// BCrypt backends; BCrypt is Windows-only and libsodium's AES is x86-only, so
// Android (arm64) and other non-Windows targets need OpenSSL - which is not
// vendored here. mbedTLS already is (it backs libcurl's TLS off Windows), so
// this file provides GNS's symmetric AES-GCM, digests, one-time init and secure
// random through it, consolidating what the OpenSSL backend splits across
// crypto_openssl.cpp / crypto_digest_opensslevp.cpp / crypto_symmetric_opensslevp.cpp.
// The 25519 primitives come from the reference (donna) sources, as with BCrypt.

#include "crypto.h"
#ifdef VALVE_CRYPTO_MBEDTLS

#include <tier0/dbg.h>

#if defined( _WIN32 )
#include "winlite.h"
#else
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#endif

#include <mbedtls/gcm.h>
#include <mbedtls/md.h>

// --- Symmetric AES-GCM ------------------------------------------------------

SymmetricCryptContextBase::SymmetricCryptContextBase()
{
	m_ctx = nullptr;
	m_cbIV = 0;
	m_cbTag = 0;
}

void SymmetricCryptContextBase::Wipe()
{
	if ( m_ctx )
	{
		mbedtls_gcm_context *ctx = (mbedtls_gcm_context *)m_ctx;
		mbedtls_gcm_free( ctx );
		delete ctx;
		m_ctx = nullptr;
	}
	m_cbIV = 0;
	m_cbTag = 0;
}

bool AES_GCM_CipherContext::InitCipher( const void *pKey, size_t cbKey, size_t cbIV, size_t cbTag, bool bEncrypt )
{
	// mbedTLS picks the direction per operation, so bEncrypt is not needed here.
	(void)bEncrypt;

	if ( cbKey != 128 / 8 && cbKey != 192 / 8 && cbKey != 256 / 8 )
	{
		AssertMsg( false, "Invalid AES-GCM key size" );
		Wipe();
		return false;
	}

	mbedtls_gcm_context *ctx = (mbedtls_gcm_context *)m_ctx;
	if ( ctx )
	{
		mbedtls_gcm_free( ctx );
	}
	else
	{
		ctx = new mbedtls_gcm_context;
		if ( !ctx )
			return false;
		m_ctx = ctx;
	}
	mbedtls_gcm_init( ctx );

	if ( mbedtls_gcm_setkey( ctx, MBEDTLS_CIPHER_ID_AES, (const unsigned char *)pKey, (unsigned int)( cbKey * 8 ) ) != 0 )
	{
		Wipe();
		return false;
	}

	m_cbIV = (uint32)cbIV;
	m_cbTag = (uint32)cbTag;
	return true;
}

bool AES_GCM_EncryptContext::Encrypt(
	const void *pPlaintextData, size_t cbPlaintextData,
	const void *pIV,
	void *pEncryptedDataAndTag, uint32 *pcbEncryptedDataAndTag,
	const void *pAdditionalAuthenticationData, size_t cbAuthenticationData
) {
	mbedtls_gcm_context *ctx = (mbedtls_gcm_context *)m_ctx;
	if ( !ctx )
	{
		AssertMsg( false, "Not initialized!" );
		*pcbEncryptedDataAndTag = 0;
		return false;
	}

	// GCM adds no padding: output is ciphertext (same length as plaintext) + tag.
	uint32 cbEncryptedWithoutTag = (uint32)cbPlaintextData;
	uint32 cbEncryptedTotal = cbEncryptedWithoutTag + m_cbTag;

	if ( cbEncryptedTotal > *pcbEncryptedDataAndTag )
	{
		AssertMsg( false, "Buffer isn't big enough to hold encrypted data and tag" );
		return false;
	}

	// If we fail, callers who skip the return value must not see a stale size.
	*pcbEncryptedDataAndTag = 0;

	uint8 *pOut = (uint8 *)pEncryptedDataAndTag;
	const int ret = mbedtls_gcm_crypt_and_tag(
		ctx, MBEDTLS_GCM_ENCRYPT, cbPlaintextData,
		(const unsigned char *)pIV, m_cbIV,
		(const unsigned char *)pAdditionalAuthenticationData, cbAuthenticationData,
		(const unsigned char *)pPlaintextData, pOut,
		m_cbTag, pOut + cbEncryptedWithoutTag );
	if ( ret != 0 )
		return false;

	*pcbEncryptedDataAndTag = cbEncryptedTotal;
	return true;
}

bool AES_GCM_DecryptContext::Decrypt(
	const void *pEncryptedDataAndTag, size_t cbEncryptedDataAndTag,
	const void *pIV,
	void *pPlaintextData, uint32 *pcbPlaintextData,
	const void *pAdditionalAuthenticationData, size_t cbAuthenticationData
) {
	mbedtls_gcm_context *ctx = (mbedtls_gcm_context *)m_ctx;
	if ( !ctx )
	{
		AssertMsg( false, "Not initialized!" );
		*pcbPlaintextData = 0;
		return false;
	}

	if ( m_cbTag > cbEncryptedDataAndTag )
	{
		AssertMsg( false, "Encrypted size doesn't make sense for tag size" );
		*pcbPlaintextData = 0;
		return false;
	}
	uint32 cbEncryptedDataWithoutTag = uint32( cbEncryptedDataAndTag - m_cbTag );

	// GCM has no padding, so a too-small buffer would mean an overflow.
	if ( cbEncryptedDataWithoutTag > *pcbPlaintextData )
	{
		AssertMsg( false, "Buffer might not be big enough to hold decrypted data" );
		*pcbPlaintextData = 0;
		return false;
	}
	*pcbPlaintextData = 0;

	const uint8 *pIn = (const uint8 *)pEncryptedDataAndTag;
	const uint8 *pTag = pIn + cbEncryptedDataWithoutTag;

	const int ret = mbedtls_gcm_auth_decrypt(
		ctx, cbEncryptedDataWithoutTag,
		(const unsigned char *)pIV, m_cbIV,
		(const unsigned char *)pAdditionalAuthenticationData, cbAuthenticationData,
		pTag, m_cbTag,
		pIn, (unsigned char *)pPlaintextData );
	if ( ret != 0 )
		return false; // MBEDTLS_ERR_GCM_AUTH_FAILED: the data was tampered with

	*pcbPlaintextData = cbEncryptedDataWithoutTag;
	return true;
}

//
// !KLUDGE! Backend-agnostic, but it lives with the symmetric backend because
// putting it in crypto.cpp produces linker errors (per the OpenSSL backend).
//
bool CCrypto::SymmetricAuthEncryptWithIV(
	const void *pPlaintextData, size_t cbPlaintextData,
	const void *pIV, size_t cbIV,
	void *pEncryptedDataAndTag, uint32 *pcbEncryptedDataAndTag,
	const void *pKey, size_t cbKey,
	const void *pAdditionalAuthenticationData, size_t cbAuthenticationData,
	size_t cbTag
) {
	AES_GCM_EncryptContext ctx;
	if ( !ctx.Init( pKey, cbKey, cbIV, cbTag ) )
		return false;
	return ctx.Encrypt( pPlaintextData, cbPlaintextData, pIV, pEncryptedDataAndTag, pcbEncryptedDataAndTag, pAdditionalAuthenticationData, cbAuthenticationData );
}

bool CCrypto::SymmetricAuthDecryptWithIV(
	const void *pEncryptedDataAndTag, size_t cbEncryptedDataAndTag,
	const void *pIV, size_t cbIV,
	void *pPlaintextData, uint32 *pcbPlaintextData,
	const void *pKey, size_t cbKey,
	const void *pAdditionalAuthenticationData, size_t cbAuthenticationData,
	size_t cbTag
) {
	AES_GCM_DecryptContext ctx;
	if ( !ctx.Init( pKey, cbKey, cbIV, cbTag ) )
		return false;
	return ctx.Decrypt( pEncryptedDataAndTag, cbEncryptedDataAndTag, pIV, pPlaintextData, pcbPlaintextData, pAdditionalAuthenticationData, cbAuthenticationData );
}

// --- Digests ----------------------------------------------------------------
//
// The generic mbedtls_md dispatch is used rather than the per-algorithm entry
// points, so a digest disabled in the mbedTLS config resolves to a null info
// (fatal only if actually asked for) instead of a link error.

static void MDDigest( mbedtls_md_type_t type, const void *pData, size_t cbData, unsigned char *pOut )
{
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type( type );
	VerifyFatal( info != nullptr );
	VerifyFatal( mbedtls_md( info, (const unsigned char *)pData, cbData, pOut ) == 0 );
}

static void MDHmac( mbedtls_md_type_t type, const uint8 *pubKey, uint32 cubKey, const uint8 *pubData, uint32 cubData, unsigned char *pOut )
{
	const mbedtls_md_info_t *info = mbedtls_md_info_from_type( type );
	VerifyFatal( info != nullptr );
	VerifyFatal( mbedtls_md_hmac( info, pubKey, cubKey, pubData, cubData, pOut ) == 0 );
}

void CCrypto::GenerateMD5Digest( const void *pData, size_t cbData, MD5Digest_t *pOutputDigest )
{
	Assert( pOutputDigest );
	MDDigest( MBEDTLS_MD_MD5, pData, cbData, *pOutputDigest );
}

void CCrypto::GenerateSHA256Digest( const void *pInput, size_t cbInput, SHA256Digest_t *pOutDigest )
{
	Assert( pOutDigest );
	MDDigest( MBEDTLS_MD_SHA256, pInput, cbInput, *pOutDigest );
}

void CCrypto::GenerateHMAC256( const uint8 *pubData, uint32 cubData, const uint8 *pubKey, uint32 cubKey, SHA256Digest_t *pOutputDigest )
{
	Assert( pOutputDigest );
	MDHmac( MBEDTLS_MD_SHA256, pubKey, cubKey, pubData, cubData, *pOutputDigest );
}

void CCrypto::GenerateHMAC( const uint8 *pubData, uint32 cubData, const uint8 *pubKey, uint32 cubKey, SHADigest_t *pOutputDigest )
{
	Assert( pOutputDigest );
	MDHmac( MBEDTLS_MD_SHA1, pubKey, cubKey, pubData, cubData, *pOutputDigest );
}

// --- One-time init and secure random ---------------------------------------

void CCrypto::Init()
{
	// mbedTLS needs no global initialization for the primitives used here.
}

//
// Terminates the process on failure rather than returning false, matching the
// other backends. OS-native entropy, exactly as the OpenSSL backend does.
//
void CCrypto::GenerateRandomBlock( void *pvDest, int cubDest )
{
	AssertFatal( cubDest >= 0 );
	uint8 *pubDest = (uint8 *)pvDest;

#if defined( _WIN32 )

	typedef BYTE( NTAPI * PfnRtlGenRandom_t )( PVOID RandomBuffer, ULONG RandomBufferLength );
	static PfnRtlGenRandom_t s_pfnRtlGenRandom;
	if ( !s_pfnRtlGenRandom )
	{
		s_pfnRtlGenRandom = (PfnRtlGenRandom_t)(void *)GetProcAddress( LoadLibraryA( "advapi32.dll" ), "SystemFunction036" );
	}
	const bool bRtlGenRandomOK = s_pfnRtlGenRandom && ( s_pfnRtlGenRandom( pubDest, (unsigned long)cubDest ) == TRUE );
	AssertFatal( bRtlGenRandomOK );

#else

	// /dev/urandom is threadsafe; the note in the OpenSSL backend on not seeding a
	// user-space PRNG from it (to avoid leaking predictable state) applies here too.
	static int s_dev_urandom_fd = open( "/dev/urandom", O_RDONLY | O_CLOEXEC );
	AssertFatal( s_dev_urandom_fd >= 0 );
	size_t remaining = (size_t)cubDest;
	while ( remaining )
	{
		ssize_t urandom_result = read( s_dev_urandom_fd, pubDest + cubDest - remaining, remaining );
		AssertFatal( urandom_result > 0 || ( urandom_result < 0 && errno == EINTR ) );
		if ( urandom_result > 0 )
			remaining -= urandom_result;
	}

#endif
}

#endif // VALVE_CRYPTO_MBEDTLS
