/** Services that everyone uses. Their name alone is no sign of an attack, a page on them may be. */
export const SHARED = new Set(`github.com raw.githubusercontent.com gist.github.com gist.githubusercontent.com githubusercontent.com api.github.com codeload.github.com objects.githubusercontent.com
gitlab.com bitbucket.org google.com www.google.com drive.google.com docs.google.com sites.google.com storage.googleapis.com googleapis.com www.googleapis.com gmail.com microsoft.com www.microsoft.com learn.microsoft.com
login.microsoftonline.com microsoftonline.com graph.microsoft.com live.com login.live.com outlook.com office.com office365.com sharepoint.com onedrive.live.com windows.net blob.core.windows.net azurewebsites.net azureedge.net
telegram.org api.telegram.org t.me telegra.ph discord.com discord.gg cdn.discordapp.com discordapp.com slack.com hooks.slack.com pastebin.com rentry.co rentry.org dropbox.com www.dropbox.com dl.dropboxusercontent.com
cloudflare.com workers.dev pages.dev trycloudflare.com cloudflare-dns.com ngrok.io ngrok.com ngrok-free.app vercel.app netlify.app herokuapp.com firebaseapp.com web.app amazonaws.com s3.amazonaws.com cloudfront.net
api.ipify.org ipify.org ipinfo.io ip-api.com icanhazip.com ifconfig.me checkip.amazonaws.com ident.me myip.opendns.com npmjs.com registry.npmjs.org npmjs.org pypi.org files.pythonhosted.org rubygems.org nuget.org
transfer.sh file.io gofile.io mega.nz mega.co.nz mega.io anonfiles.com catbox.moe files.catbox.moe temp.sh bashupload.com wetransfer.com youtube.com www.youtube.com x.com twitter.com facebook.com linkedin.com www.linkedin.com reddit.com steamcommunity.com
virustotal.com www.virustotal.com anydesk.com teamviewer.com screenconnect.com connectwise.com notion.so notion.site medium.com wordpress.com blogspot.com apple.com icloud.com zoom.us adobe.com mozilla.org python.org nodejs.org openai.com api.openai.com anthropic.com claude.ai huggingface.co docker.com hub.docker.com
asp.net ado.net vb.net wa.me qurl.sh filebin.net tmpfiles.org dnslog.cn myexternalip.com api.iplocation.net iplocation.net sslip.io nip.io pythonanywhere.com pipedream.net r2.dev github.io cracked.to webhook.site requestbin.net oast.fun oast.pro oast.live interact.sh burpcollaborator.net localhost.run serveo.net bit.ly tinyurl.com tailscale.com localtonet.com example.com`.split(/\s+/))

/** Companies whose every name is theirs. Customers do not get one of these. */
export const OWNED = /(?:^|\.)(?:microsoft|windows|windowsupdate|office|office365|live|google|github|apple|icloud|adobe|mozilla|cloudflare|wasabisys|gitee|telegram|virustotal|linkedin|facebook|whatsapp)\.(?:com|org|me)$/

export const defangHost = (host: string): string => host.replaceAll('[.]', '.').replaceAll('.', '[.]')
