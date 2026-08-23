const cloudinary = require("cloudinary").v2;

const isConfigured = !!(
  process.env.CLOUDINARY_CLOUD_NAME &&
  process.env.CLOUDINARY_API_KEY &&
  process.env.CLOUDINARY_API_SECRET
);

const isProduction = (process.env.NODE_ENV || "").trim() === "production";

if (isConfigured) {
  cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
  });
  console.log("Cloudinary configured successfully");
} else {
  if (isProduction) {
    console.error("FATAL CONFIG ERROR: Cloudinary credentials missing in production mode!");
  } else {
    console.warn("Cloudinary credentials not set — fallback active for development/testing only");
  }
}

async function uploadImage(imagePayload) {
  if (!imagePayload || typeof imagePayload !== "string") return null;

  // Max 7MB payload limit check
  if (imagePayload.length > 7000000) {
    console.warn("Image payload rejected: size exceeds 7MB limit");
    return null;
  }

  // Already uploaded to Cloudinary
  if (imagePayload.startsWith("https://res.cloudinary.com/")) {
    return imagePayload;
  }

  // Arbitrary external URL check
  const httpUrlRegex = /^https?:\/\/.+\.(png|jpg|jpeg|webp|gif)(\?.*)?$/i;
  if (httpUrlRegex.test(imagePayload) && !imagePayload.startsWith("data:")) {
    if (isProduction) {
      console.warn("Arbitrary external image URL rejected in production mode");
      return null;
    }
    return imagePayload;
  }

  // Data URL MIME type & base64 format validation
  const dataUrlRegex = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
  if (!dataUrlRegex.test(imagePayload)) {
    console.warn("Image payload rejected: invalid data URL format or unsupported MIME type");
    return null;
  }

  // If Cloudinary is not configured
  if (!isConfigured) {
    if (isProduction) {
      console.error("Cloudinary upload failed: credentials not configured in production");
      return null;
    }
    // Fallback for local development/testing ONLY
    return imagePayload;
  }

  try {
    const result = await cloudinary.uploader.upload(imagePayload, {
      folder: "orb_chat",
      resource_type: "image",
      allowed_formats: ["png", "jpg", "jpeg", "webp", "gif"],
    });
    return result.secure_url;
  } catch (err) {
    console.error("Cloudinary upload failed:", err.message);
    return null;
  }
}

module.exports = { uploadImage, isConfigured };
