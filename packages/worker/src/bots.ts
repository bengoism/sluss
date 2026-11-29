const PREVIEW_BOT_PATTERNS: readonly RegExp[] = [
  /Slackbot/i,
  /Slack-ImgProxy/i,
  /TelegramBot/i,
  /WhatsApp/i,
  /Discordbot/i,
  /Twitterbot/i,
  /facebookexternalhit/i,
  /Facebot/i,
  /LinkedInBot/i,
  /Applebot/i,
  /Messages\//i,
  /iMessage/i,
  /Mattermost/i,
  /SkypeUriPreview/i,
  /MicrosoftPreview/i,
  /TeamsBot/i,
  /Signal\//i,
  /Viber/i,
  /Line\//i,
  /Pinterest/i,
  /Embedly/i,
  /Iframely/i,
  /vkShare/i,
  /WhatsAppBot/i,
  /BitlyBot/i,
  /LinkPreview/i,
  /MetaInspector/i,
];

/**
 * Returns true if the User-Agent belongs to a known link-preview / chat-unfurl bot
 * that should never consume a drop's download count.
 */
export function isPreviewBot(userAgent: string | null): boolean {
  if (!userAgent) return false;
  return PREVIEW_BOT_PATTERNS.some((pattern) => pattern.test(userAgent));
}
