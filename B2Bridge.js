export default {
	async fetch(request, env) {
		try {
			console.log('=== B2Bridge Request Start ===');
			console.log('Request URL:', request.url);
			console.log('Request Method:', request.method);

			const url = new URL(request.url);

			if (request.method !== 'GET') {
				console.log('Invalid method:', request.method);
				return new Response('Method not allowed', { status: 405 });
			}

			const fileId = url.searchParams.get('fileId');
			const img = url.searchParams.get('img');
			const width = url.searchParams.get('w');
			const height = url.searchParams.get('h');
			const token = url.searchParams.get('token');
			const format = url.searchParams.get('format') || 'jpeg';

			console.log('Query Parameters:', { fileId, img, width, height, token: token ? 'present' : 'missing', format });

			if (!fileId && !img) {
				console.log('Missing fileId and img parameters');
				return new Response('Missing fileId or img parameter', { status: 400 });
			}

			if (!token) {
				console.log('Missing authentication token');
				return new Response('Missing authentication token', { status: 401 });
			}

			console.log('Verifying JWT token...');
			const jwtValid = await verifyJWT(token, env);
			if (!jwtValid) {
				console.log('JWT verification failed');
				return new Response('Invalid or expired token', { status: 401 });
			}
			console.log('JWT verification passed');

			console.log('Building cache key...');
			const cacheKey = buildCacheKey(fileId || img, width, height, format);
			console.log('Cache key:', cacheKey);

			const cache = caches.default;
			console.log('Checking cache...');
			let cachedResponse = await cache.match(cacheKey);

			if (cachedResponse) {
				console.log('Cache HIT - returning cached response');
				const response = new Response(cachedResponse.body, cachedResponse);
				response.headers.set('X-Cache-Status', 'HIT');
				return response;
			}
			console.log('Cache MISS - proceeding with fetch');

			console.log('Loading B2 configuration...');
			const b2Config = await loadB2Config(env);
			console.log('B2 config loaded successfully');

			let imageBuffer;

			try {
				console.log('Attempting primary fetch (fileId)...');
				imageBuffer = await fetchFromB2Primary(fileId, b2Config);
				console.log('Primary fetch successful, buffer size:', imageBuffer.byteLength);
			} catch (primaryError) {
				console.warn('Primary fetch failed, trying secondary method:', primaryError.message);
				if (!img) {
					console.log('No fallback img provided, returning error');
					return new Response('Primary fetch failed and no fallback img provided', { status: 500 });
				}
				console.log('Attempting secondary fetch (img name)...');
				imageBuffer = await fetchFromB2Secondary(img, b2Config);
				console.log('Secondary fetch successful, buffer size:', imageBuffer.byteLength);
			}

			if (width || height) {
				console.log('Resize requested:', { width, height });
				const nodeBackendUrl = await env.B2Bridge_Connectors.get('NODE_BACKEND_URL');
				console.log('Node backend URL:', nodeBackendUrl);

				if (!nodeBackendUrl) {
					console.log('Resize backend URL not configured');
					return new Response('Resize backend not configured', { status: 500 });
				}

				console.log('Sending image to resize backend...');
				imageBuffer = await resizeImage(imageBuffer, width, height, format, nodeBackendUrl, token);
				console.log('Resize successful, new buffer size:', imageBuffer.byteLength);
			}

			console.log('Building response...');
			const contentType = getContentType(format);
			console.log('Content-Type:', contentType);

			const response = new Response(imageBuffer, {
				status: 200,
				headers: {
					'Content-Type': contentType,
					'Cache-Control': 'private, max-age=3600',
					'X-Cache-Status': 'MISS',
				},
			});

			console.log('Caching response...');
			await cache.put(cacheKey, response.clone());
			console.log('Response cached successfully');

			console.log('=== B2Bridge Request Complete ===');
			return response;
		} catch (error) {
			console.error('=== B2Bridge Worker Error ===');
			console.error('Error Type:', error.constructor.name);
			console.error('Error Message:', error.message);
			console.error('Error Stack:', error.stack);
			console.error('Full Error Object:', JSON.stringify(error, Object.getOwnPropertyNames(error)));
			return new Response(`Internal server error: ${error.message}`, { status: 500 });
		}
	},
};

async function verifyJWT(token, env) {
	try {
		console.log('[JWT] Starting verification...');
		const jwtSecret = await env.B2Bridge_Connectors.get('JWT_SECRET');
		console.log('[JWT] Secret retrieved:', jwtSecret ? 'yes' : 'no');
		
		if (!jwtSecret) {
			throw new Error('JWT_SECRET not configured in KV');
		}

		const parts = token.split('.');
		console.log('[JWT] Token parts count:', parts.length);
		
		const [header, payload, signature] = parts;
		if (!header || !payload || !signature) {
			console.log('[JWT] Invalid token structure');
			return false;
		}

		const dataToVerify = `${header}.${payload}`;
		const encoder = new TextEncoder();
		
		console.log('[JWT] Importing key...');
		const key = await crypto.subtle.importKey(
			'raw',
			encoder.encode(jwtSecret),
			{ name: 'HMAC', hash: 'SHA-256' },
			false,
			['verify']
		);

		console.log('[JWT] Decoding signature...');
		const signatureBuffer = base64UrlDecode(signature);
		const dataBuffer = encoder.encode(dataToVerify);

		console.log('[JWT] Verifying signature...');
		const isValid = await crypto.subtle.verify('HMAC', key, signatureBuffer, dataBuffer);

		if (!isValid) {
			console.log('[JWT] Signature verification failed');
			return false;
		}

		console.log('[JWT] Decoding payload...');
		const decodedPayload = JSON.parse(atob(base64UrlToBase64(payload)));
		const now = Math.floor(Date.now() / 1000);

		console.log('[JWT] Payload:', decodedPayload);
		console.log('[JWT] Expiration check - exp:', decodedPayload.exp, 'now:', now);

		if (decodedPayload.exp && decodedPayload.exp < now) {
			console.log('[JWT] Token expired');
			return false;
		}

		console.log('[JWT] Verification successful');
		return true;
	} catch (error) {
		console.error('[JWT] Verification error:', error.message);
		console.error('[JWT] Error stack:', error.stack);
		return false;
	}
}

function base64UrlToBase64(str) {
	str = str.replace(/-/g, '+').replace(/_/g, '/');
	while (str.length % 4) {
		str += '=';
	}
	return str;
}

function base64UrlDecode(str) {
	const base64 = base64UrlToBase64(str);
	const binary = atob(base64);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes.buffer;
}

async function loadB2Config(env) {
	try {
		console.log('[B2Config] Loading configuration from KV...');
		const keyId = await env.B2Bridge_Connectors.get('B2_KEY_ID');
		const appKey = await env.B2Bridge_Connectors.get('B2_APP_KEY');
		const bucket = await env.B2Bridge_Connectors.get('B2_BUCKET');
		const endpoint = await env.B2Bridge_Connectors.get('B2_ENDPOINT');
		const downloadUrlBase = await env.B2Bridge_Connectors.get('B2_DOWNLOAD_URL_BASE');

		console.log('[B2Config] Loaded:', {
			keyId: keyId ? 'set' : 'MISSING',
			appKey: appKey ? 'set' : 'MISSING',
			bucket: bucket || 'MISSING',
			endpoint: endpoint || 'MISSING',
			downloadUrlBase: downloadUrlBase || 'MISSING'
		});

		if (!keyId || !appKey || !bucket || !endpoint) {
			throw new Error('B2 configuration incomplete in KV storage');
		}

		return { keyId, appKey, bucket, endpoint, downloadUrlBase };
	} catch (error) {
		console.error('[B2Config] Error:', error.message);
		throw error;
	}
}

async function fetchFromB2Primary(fileId, b2Config) {
	try {
		console.log('[B2Primary] Starting fetch with fileId:', fileId);
		console.log('[B2Primary] fileId is null?', fileId === null);
		console.log('[B2Primary] fileId type:', typeof fileId);
		
		const downloadUrl = `https://f003.backblazeb2.com/b2api/v4/b2_download_file_by_id?fileId=${fileId}`;
		console.log('[B2Primary] Download URL:', downloadUrl);

		const credentialsString = `${b2Config.keyId}:${b2Config.appKey}`;
		console.log('[B2Primary] Credentials string:', credentialsString);
		const credentials = btoa(credentialsString);
		console.log('[B2Primary] Encoded credentials (base64):', credentials);
		console.log('[B2Primary] Authorization header will be: Basic', credentials);

		console.log('[B2Primary] Sending fetch request...');
		console.log('[B2Primary] Request details:', {
			method: 'GET',
			url: downloadUrl,
			headers: {
				Authorization: `Basic ${credentials}`
			}
		});

		const response = await fetch(downloadUrl, {
			headers: {
				Authorization: `Basic ${credentials}`,
			},
		});

		console.log('[B2Primary] Response status:', response.status, response.statusText);
		console.log('[B2Primary] Response headers:', Object.fromEntries(response.headers));
		
		let responseBody;
		try {
			responseBody = await response.text();
			console.log('[B2Primary] Response body:', responseBody);
		} catch (e) {
			console.log('[B2Primary] Could not read response body');
		}

		if (!response.ok) {
			throw new Error(`B2 primary fetch failed: ${response.status} ${response.statusText}`);
		}

		console.log('[B2Primary] Converting to arrayBuffer...');
		const buffer = await response.arrayBuffer();
		console.log('[B2Primary] Success, buffer size:', buffer.byteLength);
		return buffer;
	} catch (error) {
		console.error('[B2Primary] Error:', error.message);
		throw new Error(`B2 primary fetch failed: ${error.message}`);
	}
}

async function fetchFromB2Secondary(imageName, b2Config) {
	try {
		console.log('[B2Secondary] Starting fetch with imageName:', imageName);
		console.log('[B2Secondary] imageName type:', typeof imageName);
		
		const s3Url = `https://${b2Config.bucket}.${b2Config.endpoint}/${imageName}`;
		console.log('[B2Secondary] Bucket:', b2Config.bucket);
		console.log('[B2Secondary] Endpoint:', b2Config.endpoint);
		console.log('[B2Secondary] S3 URL:', s3Url);

		const credentialsString = `${b2Config.keyId}:${b2Config.appKey}`;
		console.log('[B2Secondary] Credentials string:', credentialsString);
		const credentials = btoa(credentialsString);
		console.log('[B2Secondary] Encoded credentials (base64):', credentials);
		console.log('[B2Secondary] Authorization header will be: Basic', credentials);

		console.log('[B2Secondary] Sending fetch request...');
		console.log('[B2Secondary] Request details:', {
			method: 'GET',
			url: s3Url,
			headers: {
				Authorization: `Basic ${credentials}`
			}
		});

		const response = await fetch(s3Url, {
			headers: {
				Authorization: `Basic ${credentials}`,
			},
		});

		console.log('[B2Secondary] Response status:', response.status, response.statusText);
		console.log('[B2Secondary] Response headers:', Object.fromEntries(response.headers));
		
		let responseBody;
		try {
			responseBody = await response.text();
			console.log('[B2Secondary] Response body:', responseBody);
		} catch (e) {
			console.log('[B2Secondary] Could not read response body');
		}

		if (!response.ok) {
			throw new Error(`B2 secondary fetch failed: ${response.status} ${response.statusText}`);
		}

		console.log('[B2Secondary] Converting to arrayBuffer...');
		const buffer = await response.arrayBuffer();
		console.log('[B2Secondary] Success, buffer size:', buffer.byteLength);
		return buffer;
	} catch (error) {
		console.error('[B2Secondary] Error:', error.message);
		throw error;
	}
}

async function resizeImage(imageBuffer, width, height, format, backendUrl, token) {
	try {
		console.log('[Resize] Starting resize operation');
		console.log('[Resize] Parameters:', { width, height, format, backendUrl: backendUrl ? 'set' : 'missing' });

		const formData = new FormData();
		console.log('[Resize] Creating blob from buffer...');
		const imageBlob = new Blob([imageBuffer]);
		console.log('[Resize] Blob created, size:', imageBlob.size);
		formData.append('image', imageBlob);
		if (width) formData.append('width', width);
		if (height) formData.append('height', height);
		formData.append('format', format);
		console.log('[Resize] Form data prepared');

		console.log('[Resize] Sending POST request to backend');
		console.log('[Resize] Backend URL:', backendUrl);
		console.log('[Resize] Authorization header: Bearer', token);
		console.log('[Resize] Request details:', {
			method: 'POST',
			url: backendUrl,
			headers: {
				Authorization: `Bearer ${token}`
			},
			body: 'FormData with image blob'
		});

		const response = await fetch(backendUrl, {
			method: 'POST',
			headers: {
				Authorization: `Bearer ${token}`,
			},
			body: formData,
		});

		console.log('[Resize] Response status:', response.status, response.statusText);
		console.log('[Resize] Response headers:', Object.fromEntries(response.headers));

		let responseBody;
		try {
			responseBody = await response.text();
			console.log('[Resize] Response body:', responseBody);
		} catch (e) {
			console.log('[Resize] Could not read response body');
		}

		if (!response.ok) {
			throw new Error(`Resize backend failed: ${response.status} ${response.statusText}`);
		}

		console.log('[Resize] Converting response to arrayBuffer...');
		const buffer = await response.arrayBuffer();
		console.log('[Resize] Success, new buffer size:', buffer.byteLength);
		return buffer;
	} catch (error) {
		console.error('[Resize] Error:', error.message);
		throw error;
	}
}

function buildCacheKey(identifier, width, height, format) {
	try {
		console.log('[Cache] Building cache key...');
		const dimensions = width && height ? `${width}x${height}` : width ? `${width}xauto` : height ? `autox${height}` : 'original';
		const cacheKey = new Request(`https://cache.internal/${identifier}:${dimensions}:${format}`);
		console.log('[Cache] Cache key created:', `https://cache.internal/${identifier}:${dimensions}:${format}`);
		return cacheKey;
	} catch (error) {
		console.error('[Cache] Error building cache key:', error.message);
		throw error;
	}
}

function getContentType(format) {
	try {
		console.log('[ContentType] Determining type for format:', format);
		const types = {
			jpeg: 'image/jpeg',
			jpg: 'image/jpeg',
			png: 'image/png',
			webp: 'image/webp',
			avif: 'image/avif',
		};
		const contentType = types[format.toLowerCase()] || 'image/jpeg';
		console.log('[ContentType] Resolved to:', contentType);
		return contentType;
	} catch (error) {
		console.error('[ContentType] Error:', error.message);
		return 'image/jpeg';
	}
}
